package cockpitapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// The setup API listens on permissioned Unix sockets only: no TCP listener
// exists, and only root and the Caddy service user may connect.

// capabilitySocketName is the second socket, beside the configured one.
const capabilitySocketName = "capability.sock"

const (
	routeFirstStart = "/setup/api/first-start"
	routeStorage    = "/setup/api/storage-options"
	routePlan       = "/setup/api/first-start/plan"
	routeResume     = "/setup/api/first-start/resume"
	routeFirstRun   = "/setup/api/first-run"
)

// routeLabel maps a request target to a log-safe route name without paths or queries.
func routeLabel(target string) string {
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target = target[:i]
	}
	switch target {
	case routeFirstStart, routeStorage, routePlan, routeJob, routeResume, routeFirstRun, routeReboot:
		return target
	}
	return "unknown"
}

func (a *App) caddyUID() (uint32, bool) {
	account, err := user.Lookup(a.Cfg.CaddyUser)
	if err != nil {
		return 0, false
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	return uint32(uid), err == nil
}

func (a *App) defaultPolicy() PeerPolicy {
	uid, ok := a.caddyUID()
	return NewPeerPolicy(uid, ok)
}

func peerCredential(conn net.Conn) PeerCredential {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerCredential{}
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return PeerCredential{}
	}
	var credentials *unix.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		credentials, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || sockErr != nil || credentials == nil {
		return PeerCredential{}
	}
	return NewPeerCredential(credentials.Uid)
}

// gatedListener drops unauthorized peers without a response, bounds the
// number of live connections, and gives every connection one wall-clock
// deadline for reading its request. A trickling client cannot extend it.
type gatedListener struct {
	Listener net.Listener
	app      *App
	gate     chan struct{}
}

func (l *gatedListener) Close() error { return l.Listener.Close() }

func (l *gatedListener) Addr() net.Addr { return l.Listener.Addr() }

type gatedConn struct {
	Conn    net.Conn
	auth    Authorized
	release func()
	once    sync.Once
}

func (c *gatedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func (c *gatedConn) Read(b []byte) (int, error) { return c.Conn.Read(b) }

func (c *gatedConn) Write(b []byte) (int, error) { return c.Conn.Write(b) }

func (c *gatedConn) LocalAddr() net.Addr { return c.Conn.LocalAddr() }

func (c *gatedConn) RemoteAddr() net.Addr { return c.Conn.RemoteAddr() }

func (c *gatedConn) SetDeadline(t time.Time) error { return c.Conn.SetDeadline(t) }

func (c *gatedConn) SetReadDeadline(t time.Time) error { return c.Conn.SetReadDeadline(t) }

func (c *gatedConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(t) }

func (l *gatedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		auth, allowed := l.app.Policy().Authorize(peerCredential(conn))
		if !allowed {
			l.app.diagnostic("nas-setup-api rejected a connection from an unauthorized peer")
			_ = conn.Close()
			continue
		}
		select {
		case l.gate <- struct{}{}:
		default:
			l.app.diagnostic("nas-setup-api at connection limit; rejecting connection")
			_ = conn.Close()
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(l.app.Cfg.SocketTimeout))
		return &gatedConn{Conn: conn, auth: auth, release: func() { <-l.gate }}, nil
	}
}

// Server is the bound setup API.
type Server struct {
	surfaces []surfaceServer
}

type surfaceServer struct {
	http   *http.Server
	listen net.Listener
}

type diagnosticWriter struct{ app *App }

func (w diagnosticWriter) Write(p []byte) (int, error) {
	w.app.diagnostic("nas-setup-api server: " + strings.TrimSpace(string(p)))
	return len(p), nil
}

func (a *App) permissionSetupSocket(path string) error {
	dir := filepath.Dir(path)
	group, err := user.LookupGroup(a.Cfg.CaddyGroup)
	if err != nil {
		// #nosec G302 -- socket parent directory is owner-only without the service group.
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		// #nosec G302 -- this is a Unix socket node, with owner-only access.
		return os.Chmod(path, 0o700)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	// Production runs as root and takes ownership; elsewhere (tests) the
	// group and other bits apply without changing ownership.
	_ = os.Chown(dir, 0, gid)
	// #nosec G302 -- the socket parent directory permits traversal by the configured proxy group.
	if err := os.Chmod(dir, 0o750); err != nil {
		return err
	}
	_ = os.Chown(path, 0, gid)
	// #nosec G302 -- the proxy's dedicated group must be able to connect to the socket.
	return os.Chmod(path, 0o770)
}

// NewServer binds the setup socket and the capability socket beside it.
func (a *App) NewServer(path string) (*Server, error) {
	server := &Server{}
	for _, socket := range []struct {
		surface surface
		path    string
	}{
		{forwardAuthSurface, path},
		{capabilitySurface, filepath.Join(filepath.Dir(path), capabilitySocketName)},
	} {
		bound, err := a.bindSurface(socket.surface, socket.path)
		if err != nil {
			for _, other := range server.surfaces {
				_ = other.listen.Close()
			}
			return nil, err
		}
		server.surfaces = append(server.surfaces, bound)
	}
	return server, nil
}

func (a *App) bindSurface(served surface, path string) (surfaceServer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return surfaceServer{}, err
	}
	if info, err := os.Lstat(path); err == nil && info.Mode().Type() == os.ModeSocket {
		_ = os.Remove(path)
	}
	// Bind under a restrictive umask so the node is never briefly world-accessible.
	previous := unix.Umask(0o177)
	listener, err := net.Listen("unix", path)
	unix.Umask(previous)
	if err != nil {
		return surfaceServer{}, err
	}
	if err := a.permissionSetupSocket(path); err != nil {
		_ = listener.Close()
		return surfaceServer{}, err
	}
	limit := a.Cfg.MaxConnections
	if limit < 1 {
		limit = 8
	}
	gate := make(chan struct{}, limit)
	server := &http.Server{
		Handler: &setupHandler{app: a, surface: served},
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			if c, ok := conn.(*gatedConn); ok {
				return context.WithValue(ctx, authorizedKey{}, c.auth)
			}
			return ctx
		},
		MaxHeaderBytes: 64 << 10,
		// One wall-clock deadline for the whole request; handlers clear it once
		// the body is read so slow commands can still answer.
		ReadTimeout: a.Cfg.SocketTimeout,
		ErrorLog:    log.New(diagnosticWriter{a}, "", 0),
	}
	server.SetKeepAlivesEnabled(false)
	return surfaceServer{server, &gatedListener{Listener: listener, app: a, gate: gate}}, nil
}

// Serve blocks until Close. When one surface fails, the other one stops too.
func (s *Server) Serve() error {
	results := make(chan error, len(s.surfaces))
	for _, bound := range s.surfaces {
		go func() { results <- bound.http.Serve(bound.listen) }()
	}
	var failure error
	for range s.surfaces {
		if err := <-results; !errors.Is(err, http.ErrServerClosed) {
			failure = errors.Join(failure, err, s.Close())
		}
	}
	return failure
}

// Close also closes a listener that is not served yet.
func (s *Server) Close() error {
	var failure error
	for _, bound := range s.surfaces {
		failure = errors.Join(failure, bound.http.Close())
		_ = bound.listen.Close()
	}
	return failure
}

// Serve runs the setup API on an absolute socket path until interrupted.
func (a *App) Serve(path string) error {
	socket, err := syspath.NewAbs(path)
	if err != nil {
		return errors.New("serve requires an absolute socket path")
	}
	path = socket.String()
	server, err := a.NewServer(path)
	if err != nil {
		return err
	}
	a.info("nas-setup-api listening on unix:" + path)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); _ = server.Close() }()
	return server.Serve()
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

	auth, ok := r.Context().Value(authorizedKey{}).(Authorized)
	if !ok || !auth.valid {
		send(http.StatusForbidden, errorBody{"Peer is not authorized"})
		return
	}
	// The server would otherwise wait for a body that nobody will read, and
	// keep the connection's slot until the deadline.
	refuse := func(err error) {
		_ = control.SetReadDeadline(time.Now())
		fail(err)
	}
	if !h.surface.serves(r.RequestURI) {
		refuse(statusError(http.StatusNotFound, "Not found"))
		return
	}
	if h.surface == capabilitySurface {
		action, err := a.admitCapability(r)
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
		return
	}
	switch r.Method {
	case http.MethodGet:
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
	case http.MethodPost:
		if !OriginPermitted(r.Host, r.Header.Values("Origin")) {
			fail(statusError(403, "Cross-origin setup requests are not permitted"))
			return
		}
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
	default:
		send(http.StatusNotImplemented, errorBody{"Unsupported method"})
	}
}

// admitCapability decides on a request of the capability surface from its head
// alone. The body is never read: no action of this surface takes one.
func (a *App) admitCapability(r *http.Request) (func(Authorized) (int, any, error), error) {
	var action func(Authorized) (int, any, error)
	switch {
	case r.Method == http.MethodGet && r.RequestURI == routeJob:
		authority, err := a.authorizedJob(r)
		if err != nil {
			return nil, err
		}
		action = func(Authorized) (int, any, error) {
			status, err := a.liveJobStatus(authority.Job())
			return 200, status, err
		}
	case r.Method == http.MethodPost && r.RequestURI == routeReboot:
		if !OriginPermitted(r.Host, r.Header.Values("Origin")) {
			return nil, statusError(403, "Cross-origin setup requests are not permitted")
		}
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
	default:
		return nil, statusError(http.StatusMethodNotAllowed, "Unsupported method")
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return nil, apiErrorf("This request takes no message body")
	}
	return action, nil
}

// readBody enforces the request framing. GET requests may not carry a body;
// POST requests need exactly one Content-Length and no Transfer-Encoding.
func readBody(r *http.Request) ([]byte, error) {
	chunked := len(r.TransferEncoding) > 0 || r.Header.Get("Transfer-Encoding") != ""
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

func (a *App) handleGet(_ Authorized, r *http.Request) (int, any, error) {
	switch r.RequestURI {
	case routeFirstStart:
		status, err := a.firstStartStatus()
		return 200, status, err
	case routeStorage:
		options, err := a.commandDocument([]string{a.setupEntry(), "storage-options"}, false, seconds(60), nil)
		return 200, options, err
	}
	return 404, errorBody{"Not found"}, nil
}

func (a *App) startFirstStartHTTP(request FirstStartRequest) (StartOutcome, error) {
	if a.startFirstStartFn != nil {
		return a.startFirstStartFn(request)
	}
	return a.StartFirstStart(request)
}

const storageHostBusy = "A storage-host operation is still active; retry after it exits"

func (a *App) handlePost(auth Authorized, r *http.Request, body []byte) (int, any, error) {
	switch r.RequestURI {
	case routePlan:
		input, err := objectBody(body)
		if err != nil {
			return 0, nil, err
		}
		plan, err := a.commandDocument([]string{a.setupEntry(), "create-first-start-plan", "--config", a.Cfg.FirstRunConfig}, false, seconds(60), &input)
		return 200, plan, err
	case routeFirstRun:
		request, err := DecodeFirstStartBody(body)
		if err != nil {
			return 0, nil, err
		}
		return a.handleFirstRun(auth, request)
	case routeResume:
		if err := emptyBody(body); err != nil {
			return 0, nil, err
		}
		return a.handleResume(auth)
	}
	if _, err := objectBody(body); err != nil {
		return 0, nil, err
	}
	return 404, errorBody{"Not found"}, nil
}

func (a *App) handleFirstRun(_ Authorized, request FirstStartRequest) (int, any, error) {
	if active, ok := a.readActiveSetupJob(); ok {
		saved, err := a.firstStartJobStatus(active)
		if err != nil {
			return 0, nil, err
		}
		if !saved.terminal() {
			live, err := a.firstStartWorkerLive(active)
			if err != nil {
				return 0, nil, err
			}
			if live {
				return 0, nil, statusError(409, "A first-start job is already active; resume it instead")
			}
		}
	}
	storageActive, err := a.storageHostUnitsActive()
	if err != nil {
		return 0, nil, err
	}
	if storageActive {
		return 0, nil, statusError(409, storageHostBusy)
	}
	outcome, err := a.startFirstStartHTTP(request)
	if err != nil {
		return 0, nil, err
	}
	switch {
	case outcome.submitted != nil:
		job := *outcome.submitted
		a.RevokeAllSetupCapabilities()
		capability, err := a.IssueSetupCapability(job)
		if err != nil {
			return 0, nil, err
		}
		raw, err := marshalPlain(outcome)
		if err != nil {
			return 0, nil, err
		}
		response, err := withFields(raw, field{"capability", capability.String()})
		return 200, response, err
	case outcome.complete != nil:
		a.RevokeAllSetupCapabilities()
		a.clearActiveSetupJob()
		capability, err := a.IssueCompletedSetupCapability(*outcome.complete)
		if err != nil {
			return 0, nil, err
		}
		response, err := withFields(outcome.complete.raw, field{"capability", capability.String()})
		return 200, response, err
	}
	return 0, nil, errors.New("first-start produced no outcome")
}

// liveJobStatus reads the job's report and marks a job whose worker is gone as
// failed. The report and the manual-recovery state on disk stay untouched;
// Retry still rechecks worker, storage and journal safety.
func (a *App) liveJobStatus(job JobID) (JobStatus, error) {
	status, err := a.firstStartJobStatus(job)
	if err != nil || status.terminal() {
		return status, err
	}
	live, err := a.firstStartWorkerLive(job)
	if err != nil || live {
		return status, err
	}
	// The worker may have finished between the two reads.
	status, err = a.firstStartJobStatus(job)
	if err != nil || status.terminal() {
		return status, err
	}
	storageActive, err := a.storageHostUnitsActive()
	if err != nil {
		return JobStatus{}, err
	}
	if storageActive {
		return JobStatus{}, statusError(409, storageHostBusy)
	}
	return status.merge(
		field{"status", "failed"}, field{"previousStatus", status.Status},
		field{"message", "The setup worker stopped before reporting completion. " +
			"Review the setup journal and any manual-recovery requirements before retrying."},
	)
}

func (a *App) handleResume(_ Authorized) (int, any, error) {
	job, ok := a.readActiveSetupJob()
	if !ok {
		status, err := a.firstStartStatus()
		if err != nil || !status.Complete() {
			return 404, errorBody{"No resumable setup state"}, nil
		}
		a.RevokeAllSetupCapabilities()
		capability, err := a.IssueCompletedSetupCapability(status)
		if err != nil {
			return 0, nil, err
		}
		response, err := withFields(status.raw, field{"capability", capability.String()})
		return 200, response, err
	}
	status, err := a.liveJobStatus(job)
	if errors.Is(err, errJobMalformed) {
		a.clearActiveSetupJob()
		a.RevokeJobCapabilities(job)
		return 404, errorBody{"No active setup job"}, nil
	}
	if err != nil {
		// A live worker may still own the job, so keep its record.
		return 0, nil, err
	}
	a.RevokeJobCapabilities(job)
	capability, err := a.IssueSetupCapability(job)
	if err != nil {
		return 0, nil, err
	}
	response, err := withFields(status.raw, field{"capability", capability.String()})
	return 200, response, err
}

func (a *App) handleReboot(_ Authorized, authority RebootAuthority) (int, any, error) {
	result, err := a.reboot(authority)
	if err != nil {
		return 0, nil, err
	}
	a.RevokeAllSetupCapabilities()
	a.clearActiveSetupJob()
	return 200, result, nil
}
