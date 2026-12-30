package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

const (
	maxRequest = 16 << 10
	// maxRequests bounds the requests of one application at one time.
	maxRequests = 4
	// apiIdle ends the program after a time without a request. Its socket
	// starts it again.
	apiIdle     = 5 * time.Minute
	apiShutdown = 30 * time.Second
)

// requestStatus translates a refusal. Any other failure can name parts of the NAS
// that the caller may not see, so only the journal gets the reason.
func requestStatus(err error) (int, string) {
	switch {
	case errors.Is(err, ErrLocked):
		return http.StatusServiceUnavailable, err.Error()
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden, err.Error()
	case errors.Is(err, ErrUnknown):
		return http.StatusNotFound, err.Error()
	case errors.Is(err, ErrConflict):
		return http.StatusConflict, err.Error()
	case errors.As(err, new(*oplock.OperationBusyError)):
		return http.StatusTooManyRequests, "another operation of the NAS runs; try again later"
	}
	return http.StatusInternalServerError, "the NAS could not do this; an administrator finds the reason in the journal"
}

func decodeRequest(request *http.Request, value any) error {
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(value)
	if err == nil && decoder.Decode(new(any)) != io.EOF {
		err = errors.New("one JSON object is expected")
	}
	return err
}

// Handler answers the requests of the caller.
func (caller Caller) Handler() http.Handler {
	mux := http.NewServeMux()
	reply := func(writer http.ResponseWriter, status int, value any) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(status)
		_ = json.NewEncoder(writer).Encode(value)
	}
	handle := func(pattern string, work func(context.Context, *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(writer http.ResponseWriter, request *http.Request) {
			request.Body = http.MaxBytesReader(writer, request.Body, maxRequest)
			// A change that has begun ends also when the caller hangs up.
			value, err := work(context.WithoutCancel(request.Context()), request)
			if invalid := (invalidRequest{}); errors.As(err, &invalid) {
				reply(writer, http.StatusBadRequest, map[string]string{"error": invalid.Error()})
			} else if err != nil {
				log.Printf("%s %q: %q", request.Method, request.URL.Path, err.Error()) // #nosec G706 -- the quotes keep the text of the caller on one line
				status, text := requestStatus(err)
				reply(writer, status, map[string]string{"error": text})
			} else {
				reply(writer, http.StatusOK, value)
			}
		})
	}
	handle("GET /v1/applications", func(ctx context.Context, _ *http.Request) (any, error) { return caller.List(ctx) })
	handle("POST /v1/applications", func(ctx context.Context, request *http.Request) (any, error) {
		var create CreateRequest
		if err := decodeRequest(request, &create); err != nil {
			return nil, invalidRequest{err}
		}
		return caller.Create(ctx, create)
	})
	handle("PATCH /v1/applications/{id}", func(ctx context.Context, request *http.Request) (any, error) {
		var settings editor.Settings
		if err := decodeRequest(request, &settings); err != nil {
			return nil, invalidRequest{err}
		}
		return caller.Update(ctx, request.PathValue("id"), settings)
	})
	for pattern, work := range map[string]func(context.Context, string) (Application, error){
		"GET /v1/applications/{id}":          caller.Inspect,
		"POST /v1/applications/{id}/start":   caller.Start,
		"POST /v1/applications/{id}/stop":    caller.Stop,
		"POST /v1/applications/{id}/restart": caller.Restart,
	} {
		handle(pattern, func(ctx context.Context, request *http.Request) (any, error) {
			return work(ctx, request.PathValue("id"))
		})
	}
	return mux
}

type invalidRequest struct{ err error }

func (e invalidRequest) Error() string { return fmt.Sprintf("invalid request: %v", e.err) }

// Serve answers on the listener until ctx ends or no request came for a while.
func (caller Caller) Serve(ctx context.Context, listener net.Listener) error {
	return serveApplicationAPI(ctx, listener, caller.Handler(), apiIdle)
}

func serveApplicationAPI(ctx context.Context, listener net.Listener, inner http.Handler, idleTimeout time.Duration) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var open atomic.Int64
	idle := time.AfterFunc(idleTimeout, func() {
		if open.Load() == 0 {
			stop()
		}
	})
	defer idle.Stop()
	server := &http.Server{
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			count := open.Add(1)
			idle.Stop()
			defer func() {
				if open.Add(-1) == 0 {
					idle.Reset(idleTimeout)
				}
			}()
			if count > maxRequests {
				http.Error(writer, `{"error":"too many requests at one time"}`, http.StatusTooManyRequests)
				return
			}
			inner.ServeHTTP(writer, request)
		}),
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), apiShutdown)
	defer cancel()
	return server.Shutdown(shutdown)
}
