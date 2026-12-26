// +gobra

package unlockapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// SocketTimeout bounds reading a request and writing its answer.
const SocketTimeout = 30 * time.Second

// Server is the HTTP handler.
type Server struct {
	Host      *Host
	Activator Activator
	Throttle  *Throttle
}

type statusDocument struct {
	Busy              bool   `json:"busy"`
	Locked            bool   `json:"locked"`
	RetryAfterSeconds int    `json:"retryAfterSeconds"`
	SetupComplete     bool   `json:"setupComplete"`
	LastFailure       string `json:"lastFailure"`
}

type unlockedDocument struct {
	Locked   bool   `json:"locked"`
	Unlocked bool   `json:"unlocked"`
	Warning  string `json:"warning,omitempty"`
}

type errorDocument struct {
	Error string `json:"error"`
}

// @ requires w != nil
func writeJSON(w http.ResponseWriter, status int, v any, retryAfter int) {
	body, _ := json.Marshal(v)
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "no-store")
	if retryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(retryAfter))
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// @ requires w != nil && acc(e, _)
func writeError(w http.ResponseWriter, e *apiError) {
	writeJSON(w, e.status, errorDocument{Error: e.msg}, e.retryAfter)
}

/*@
pred (s *Server) Mem() {
	acc(s, _) && s.Host != nil && acc(s.Host.Mem(), _) && s.Activator != nil &&
	acc(s.Activator.Mem(), _) && s.Throttle != nil && acc(s.Throttle.Ready(), _)
}
@*/

// @ ensures allowed == (method == http.MethodPost && path == "/unlock/api/activate" && query == "")
// @ decreases
func activationRoute(method, path, query string) (allowed bool) {
	return method == http.MethodPost && path == "/unlock/api/activate" && query == ""
}

// ServeHTTP routes the two endpoints.
// @ requires acc(s.Mem(), _)
// @ requires w != nil && acc(r, _) && r.URL != nil && acc(r.URL, _) && r.Body != nil
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// @ unfold acc(s.Mem(), _)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/unlock/api/status" && r.URL.RawQuery == "":
		writeJSON(w, http.StatusOK, statusDocument{
			Busy: s.Throttle.Busy(), Locked: s.Host.Locked(),
			RetryAfterSeconds: s.Throttle.RetryAfter(time.Now()), SetupComplete: s.Host.SetupComplete(),
			LastFailure: s.Throttle.LastFailure(),
		}, 0)
	case activationRoute(r.Method, r.URL.Path, r.URL.RawQuery):
		s.activate(w, r)
	default:
		writeError(w, reject(http.StatusNotFound, "Not found"))
	}
}

// @ requires acc(s.Mem(), _)
// @ requires w != nil && acc(r, _) && r.Body != nil
// @ requires r.URL != nil && acc(r.URL, _)
// @ requires r.Method == http.MethodPost && r.URL.Path == "/unlock/api/activate" && r.URL.RawQuery == ""
func (s *Server) activate(w http.ResponseWriter, r *http.Request) {
	// @ unfold acc(s.Mem(), _)
	session, aerr /*@, origins, users, groups @*/ := authorize(r)
	if aerr != nil {
		writeError(w, aerr)
		return
	}
	req, aerr := readUnlockRequest(r /*@, session @*/)
	if aerr != nil {
		writeError(w, aerr)
		return
	}
	defer req.Destroy()
	if !s.Host.SetupComplete() {
		writeError(w, reject(http.StatusConflict, "First-start setup is not complete."))
		return
	}
	if !s.Host.Locked() {
		writeJSON(w, http.StatusOK, unlockedDocument{Locked: false, Unlocked: true}, 0)
		return
	}
	slot, aerr /*@, wasRunning, wait @*/ := s.Throttle.Acquire(time.Now())
	if aerr != nil {
		writeError(w, aerr)
		return
	}
	// Another activation may have changed the ready marker before we acquired the slot.
	setupComplete := s.Host.SetupComplete()
	if !setupComplete {
		slot.abandon()
		writeError(w, reject(http.StatusConflict, "First-start setup is not complete."))
		return
	}
	locked := s.Host.Locked()
	if !locked {
		slot.abandon()
		writeJSON(w, http.StatusOK, unlockedDocument{Locked: false, Unlocked: true}, 0)
		return
	}
	// @ assert OriginSpec(r.Host, origins) && SessionSpec(users, groups) && setupComplete && locked && slot.Token()
	// @ unfold acc(s.Host.Mem(), _)
	s.Host.Log.Notice(fmt.Sprintf("nas-unlock-api: unlock attempt by Authentik user %q", session.User()))
	// The activation must finish even if the browser disconnects.
	result := s.Activator.Activate(context.WithoutCancel(r.Context()), req.Password())
	req.Destroy()
	completedAt := time.Now()
	s.Host.Log.Unlock(session.User().String(), result.Outcome == Activated || result.Outcome == CommitCleanupFailed)
	s.Throttle.SetLastFailure("")
	switch result.Outcome {
	case Activated, CommitCleanupFailed:
		slot.Release(true, completedAt)
		s.Host.Log.Notice(fmt.Sprintf("nas-unlock-api: unlocked by Authentik user %q", session.User()))
		writeJSON(w, http.StatusOK, unlockedDocument{Locked: false, Unlocked: true, Warning: result.message()}, 0)
	case WrongPassword:
		s.Host.RestoreLockedIdentity(context.WithoutCancel(r.Context()))
		slot.Release(false, completedAt)
		writeError(w, reject(result.Outcome.status(), result.message()))
	case ActivationFailed, RecoveryRequired, RolledBack, RollbackIncomplete, TimedOut:
		s.Throttle.SetLastFailure(result.message())
		// The password was accepted; only refused passwords earn a delay.
		s.Host.RestoreLockedIdentity(context.WithoutCancel(r.Context()))
		slot.abandon()
		writeError(w, reject(result.Outcome.status(), result.message()))
	}
}

// NewHTTPServer applies the HTTP/1.0-style connection policy.
func NewHTTPServer(h http.Handler) *http.Server {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: SocketTimeout,
		ReadTimeout:       SocketTimeout,
		IdleTimeout:       SocketTimeout,
		MaxHeaderBytes:    16 << 10,
	}
	srv.SetKeepAlivesEnabled(false)
	return srv
}
