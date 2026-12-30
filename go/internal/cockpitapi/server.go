package cockpitapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	routeFirstStart = "/setup/api/first-start"
	routeStorage    = "/setup/api/storage-options"
	routeInspect    = "/setup/api/storage/inspect"
	routeImport     = "/setup/api/storage/import"
	routePlan       = "/setup/api/first-start/plan"
	routeResume     = "/setup/api/first-start/resume"
	routeRun        = "/setup/api/first-start/run"
)

// routeLabel maps a request target to a log-safe route name without paths or queries.
func routeLabel(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	switch target {
	case routeFirstStart, routeStorage, routeInspect, routeImport, routePlan, routeJob, routeResume, routeRun, routeReboot:
		return target
	}
	return "unknown"
}

type authorizedKey struct{}

type setupHandler struct {
	app     *App
	surface surface
}

type errorBody struct {
	Error string `json:"error"`
}

func (h *setupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := h.app
	defer a.info("nas-setup-api " + r.Method + " " + routeLabel(r.RequestURI))
	control := http.NewResponseController(w)
	send := func(status int, payload any) {
		data, err := marshalPlain(payload)
		if err != nil {
			status, data = 500, []byte(`{"error":"Internal error"}`)
		}
		_ = control.SetWriteDeadline(time.Now().Add(a.Cfg.SocketTimeout))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_, _ = w.Write(data)
	}
	fail := func(err error) { send(errorStatus(err), errorBody{err.Error()}) }

	auth, _ := r.Context().Value(authorizedKey{}).(Authorized)
	// The server would otherwise wait for a body that nobody will read, and
	// keep the connection's slot until the deadline.
	refuse := func(err error) {
		_ = control.SetReadDeadline(time.Now())
		fail(err)
	}
	switch decision := admit(auth, h.surface, r.Method, r.RequestURI, r.Host, r.Header.Values("Origin")); decision {
	case refusePeer:
		send(http.StatusForbidden, errorBody{"Peer is not authorized"})
	case refuseRoute:
		refuse(statusError(http.StatusNotFound, "Not found"))
	case refuseMethod:
		if h.surface == capabilitySurface {
			refuse(statusError(http.StatusMethodNotAllowed, "Unsupported method"))
			return
		}
		send(http.StatusNotImplemented, errorBody{"Unsupported method"})
	case refuseOrigin:
		err := statusError(http.StatusForbidden, "Cross-origin setup requests are not permitted")
		if h.surface == capabilitySurface {
			refuse(err)
			return
		}
		fail(err)
	case admitJob, admitReboot:
		action, err := a.admitCapability(r, decision)
		if err != nil {
			refuse(err)
			return
		}
		_ = control.SetReadDeadline(time.Time{})
		status, payload, err := action(auth)
		if err != nil {
			fail(err)
			return
		}
		send(status, payload)
	case admitRead:
		body, err := readBody(r)
		if err == nil && len(body) != 0 {
			err = apiErrorf("GET requests must not carry a message body")
		}
		if err == nil {
			err = control.SetReadDeadline(time.Time{})
		}
		if err != nil {
			fail(err)
			return
		}
		status, payload, err := a.handleGet(auth, r)
		if err != nil {
			fail(err)
			return
		}
		send(status, payload)
	case admitWrite:
		body, err := readBody(r)
		if err != nil {
			fail(err)
			return
		}
		_ = control.SetReadDeadline(time.Time{})
		release, err := a.submissionGuard()
		if err != nil {
			fail(err)
			return
		}
		defer release()
		status, payload, err := a.handlePost(auth, r, body)
		if err != nil {
			fail(err)
			return
		}
		send(status, payload)
	}
}

// admitCapability checks the capability of an admitted request from its head
// alone. The body is never read: no action of this surface takes one.
func (a *App) admitCapability(r *http.Request, decision verdict) (func(Authorized) (int, any, error), error) {
	var action func(Authorized) (int, any, error)
	if decision == admitJob {
		authority, err := a.authorizedJob(r)
		if err != nil {
			return nil, err
		}
		action = func(Authorized) (int, any, error) {
			status, err := a.liveJobStatus(authority.Job())
			return 200, status, err
		}
	} else {
		authority, err := a.authorizeReboot(r)
		if err != nil {
			return nil, err
		}
		action = func(auth Authorized) (int, any, error) {
			release, err := a.submissionGuard()
			if err != nil {
				return 0, nil, err
			}
			defer release()
			return a.handleReboot(auth, authority)
		}
	}
	lengths := r.Header.Values("Content-Length")
	if r.ContentLength != 0 || hasTransferEncoding(r) || len(lengths) > 1 ||
		len(lengths) == 1 && (r.Method == http.MethodGet || lengths[0] != "0") {
		return nil, apiErrorf("This request takes no message body")
	}
	return action, nil
}

func hasTransferEncoding(r *http.Request) bool {
	return len(r.TransferEncoding) > 0 || len(r.Header.Values("Transfer-Encoding")) > 0
}

// readBody enforces the request framing. GET requests may not carry a body;
// POST requests need exactly one Content-Length and no Transfer-Encoding.
func readBody(r *http.Request) ([]byte, error) {
	chunked := hasTransferEncoding(r)
	if r.Method == http.MethodGet {
		if len(r.Header.Values("Content-Length")) > 0 || chunked {
			return nil, apiErrorf("GET requests must not carry a message body")
		}
		return nil, nil
	}
	if chunked {
		return nil, apiErrorf("Transfer-Encoding is not supported; send a single Content-Length")
	}
	lengths := r.Header.Values("Content-Length")
	if len(lengths) != 1 {
		return nil, statusError(411, "POST requests require exactly one Content-Length header")
	}
	length, err := strconv.ParseUint(lengths[0], 10, 63)
	if err != nil {
		return nil, apiErrorf("Content-Length is malformed")
	}
	if length > maxJSONInputBytes {
		return nil, statusError(413, "JSON request exceeds the input limit")
	}
	raw := make([]byte, length)
	if _, err := io.ReadFull(r.Body, raw); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return nil, apiErrorf("Request body was truncated")
		}
		return nil, apiErrorf("Request body could not be read within the connection deadline")
	}
	return raw, nil
}

// objectBody validates body as UTF-8 JSON object text; an empty body is {}.
func objectBody(body []byte) (string, error) {
	if len(body) == 0 {
		return "{}", nil
	}
	if !utf8.Valid(body) || !json.Valid(body) || !ValidSurrogateEscapes(body) {
		return "", apiErrorf("Invalid JSON request")
	}
	if !isJSONObject(body) {
		return "", apiErrorf("JSON request must be an object")
	}
	return string(body), nil
}

// emptyBody requires a body-less request or an empty JSON object.
func emptyBody(body []byte) error {
	text, err := objectBody(body)
	if err != nil {
		return err
	}
	var ignored struct{}
	if !decodeStrict([]byte(text), &ignored) {
		return apiErrorf("This request takes no fields")
	}
	return nil
}

func capabilityFromRequest(r *http.Request) (Capability, error) {
	token, err := NewCapability(r.Header.Get(capabilityHeader))
	if err != nil {
		return Capability{}, statusError(401, "Setup capability is missing, invalid, or expired")
	}
	return token, nil
}

func (a *App) authorizedJob(r *http.Request) (JobAuthority, error) {
	token, err := capabilityFromRequest(r)
	if err != nil {
		return JobAuthority{}, err
	}
	authority, ok := a.LookupSetupCapability(token)
	if !ok {
		return JobAuthority{}, statusError(401, "Setup capability is missing, invalid, or expired")
	}
	return authority, nil
}

func (a *App) authorizeReboot(r *http.Request) (RebootAuthority, error) {
	token, err := capabilityFromRequest(r)
	if err != nil {
		return RebootAuthority{}, err
	}
	if a.LookupCompletedSetupCapability(token) {
		return completedReboot(), nil
	}
	authority, ok := a.LookupSetupCapability(token)
	if !ok {
		return RebootAuthority{}, statusError(401, "Setup capability is missing, invalid, or expired")
	}
	return jobReboot(authority), nil
}
