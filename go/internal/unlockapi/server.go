// +gobra

package unlockapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/keepass"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Service limits.
const (
	SocketTimeout          = 30 * time.Second
	MaxConnections         = 8
	FailureBackoffBase     = 5 * time.Second
	FailureBackoffMax      = 300 * time.Second
	DefaultActivationLimit = 900 * time.Second
	// TerminationGrace bounds how long a timed-out nas-secrets may roll back
	// after SIGTERM before it is killed.
	TerminationGrace = 180 * time.Second
)

// Outcome is the result of one activation attempt. The HTTP mapping in
// Outcome.status is checked for exhaustiveness by the exhaustive linter.
type Outcome int

const (
	// Activated means nas-secrets exited 0.
	Activated Outcome = iota
	// WrongPassword means KeePassXC refused the password.
	WrongPassword
	// RolledBack means activation failed and nas-secrets rolled back.
	RolledBack
	// TimedOut means activation exceeded its limit.
	TimedOut
)

// @ requires Activated <= o && o <= TimedOut
// @ ensures o == Activated ==> res == http.StatusOK
// @ ensures o == WrongPassword ==> res == http.StatusUnauthorized
// @ ensures o == RolledBack ==> res == http.StatusInternalServerError
// @ ensures o == TimedOut ==> res == http.StatusGatewayTimeout
// @ decreases
func (o Outcome) status() (res int) {
	switch o {
	case Activated:
		return http.StatusOK
	case WrongPassword:
		return http.StatusUnauthorized
	case RolledBack:
		return http.StatusInternalServerError
	case TimedOut:
		return http.StatusGatewayTimeout
	}
	panic(fmt.Sprintf("unlockapi: unmapped outcome %d", int(o)))
}

// Result carries an outcome and the nas-secrets exit status for messages.
type Result struct {
	Outcome Outcome
	Code    int
}

func (r Result) message() string {
	switch r.Outcome {
	case Activated:
		return ""
	case WrongPassword:
		return "The KeePass database password was not accepted."
	case RolledBack:
		return fmt.Sprintf("Activation failed (status %d) and was rolled back; the NAS stays locked. "+
			"Inspect `journalctl -t nas-unlock-api` or unlock from the recovery console.", r.Code)
	case TimedOut:
		return "Unlock timed out; inspect the appliance journal."
	}
	return "Unlock failed."
}

// Logger receives journal lines; it never receives secrets.
type Logger interface{ Notice(msg string) }

// Activator runs `nas-secrets activate-stdin`.
type Activator interface {
	// @ pred Mem()

	// @ requires acc(Mem(), _)
	// @ preserves acc(pw.Inner().Mem(), 1/16)
	// @ ensures Activated <= res.Outcome && res.Outcome <= TimedOut
	Activate(ctx context.Context, pw secret.KeePassPassword) (res Result)
}

// Host is the system the service observes and restores.
type Host struct {
	SecretReady  syspath.Abs
	SetupState   syspath.Abs
	NASSecrets   cmdexec.Program
	Systemctl    cmdexec.Program
	Runner       cmdexec.Runner
	Log          Logger
	ActivationIn time.Duration
}

/*@
pred (h *Host) Mem() {
	acc(h, _) && h.Runner != nil && acc(h.Runner.Mem(), _) && h.Log != nil
}

(*Host) implements Activator {
	(h *Host) Activate(ctx context.Context, pw secret.KeePassPassword) (res Result) {
		res = h.Activate(ctx, pw)
	}
}
@*/

// Locked reports a missing ready marker.
// @ requires acc(h.Mem(), _)
func (h *Host) Locked() bool {
	// @ unfold acc(h.Mem(), _)
	st, err := os.Stat(h.SecretReady.String())
	return err != nil || !st.Mode().IsRegular()
}

// SetupComplete reports the setup state file.
// @ requires acc(h.Mem(), _)
func (h *Host) SetupComplete() bool {
	// @ unfold acc(h.Mem(), _)
	st, err := os.Stat(h.SetupState.String())
	return err == nil && st.Mode().IsRegular()
}

// Activate implements Activator. On timeout nas-secrets receives SIGTERM so
// that it can roll back; it is killed only after TerminationGrace.
// @ requires acc(h.Mem(), _)
// @ preserves acc(pw.Inner().Mem(), 1/16)
// @ ensures Activated <= res.Outcome && res.Outcome <= TimedOut
func (h *Host) Activate(ctx context.Context, pw secret.KeePassPassword) (res Result) {
	// @ unfold acc(h.Mem(), _)
	limit := h.ActivationIn
	if limit <= 0 {
		limit = DefaultActivationLimit
	}
	runCtx, cancel := context.WithTimeout(ctx, limit)
	defer release(cancel)
	c := cmdexec.New(h.NASSecrets, cmdexec.Word("activate-stdin")).
		WithTerminationGroup().WithStdin(secret.Lines(pw)).Stdout(cmdexec.Capture).Stderr(cmdexec.Capture)
	out, err := h.Runner.Run(runCtx, c)
	if errors.Is(err, context.DeadlineExceeded) || runCtx.Err() != nil {
		h.Log.Notice("nas-unlock-api: nas-secrets activate-stdin timed out")
		return Result{Outcome: TimedOut}
	}
	if err == nil && out.OK() {
		return Result{Outcome: Activated}
	}
	// nas-secrets never prints secret values; keep the tail for the journal.
	lines := bytes.Split(bytes.TrimSpace(out.Stderr), []byte("\n"))
	if len(lines) > 20 {
		// @ ghost all := lines
		lines = lines[len(lines)-20:]
		// @ assert forall i int :: { &lines[i] } 0 <= i && i < len(lines) ==> &lines[i] == &all[i+len(all)-20]
	}
	// @ invariant forall i int :: { &lines[i] } 0 <= i && i < len(lines) ==> acc(&lines[i], _)
	// @ invariant forall i, j int :: { &lines[i][j] } 0 <= i && i < len(lines) && 0 <= j && j < len(lines[i]) ==> acc(&lines[i][j], _)
	// @ invariant acc(h, _) && h.Log != nil
	// @ invariant len(lines) > 0 ==> 0 <= k && k <= len(lines)
	for _, line := range lines /*@ with k @*/ {
		if len(line) > 500 {
			line = line[:500]
		}
		if len(line) > 0 {
			h.Log.Notice("nas-unlock-api: nas-secrets: " + string(line))
		}
	}
	if bytes.Contains(out.Stderr, []byte(keepass.WrongPasswordMarker)) {
		return Result{Outcome: WrongPassword, Code: out.Code}
	}
	return Result{Outcome: RolledBack, Code: out.Code}
}

// @ trusted
// @ decreases _
func release(cancel context.CancelFunc) { cancel() }

// RestoreLockedIdentity restarts the pre-unlock Authentik layer, which a
// rolled-back activation stops through PartOf= on the protected target.
// @ requires acc(h.Mem(), _)
func (h *Host) RestoreLockedIdentity(ctx context.Context) {
	if !h.Locked() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer release(cancel)
	// @ unfold acc(h.Mem(), _)
	_, _ = h.Runner.Run(ctx, cmdexec.New(h.Systemctl, cmdexec.Word("start"),
		syspath.MustUnit("authentik-worker.service"), syspath.MustUnit("authentik.service"),
		syspath.MustUnit("nas-authentik-proxy-outpost.service")))
}

// Throttle is single-flight activation with exponential delay after
// failures. KDBX key derivation already slows each guess; this bounds how
// fast an authenticated session can drive guesses through root.
type Throttle struct {
	mu       sync.Mutex
	now      func() time.Time
	running  bool
	failures int
	until    time.Time
}

/*@
pred ThrottleInv(t *Throttle) {
	acc(&t.now) && acc(&t.failures) && acc(&t.until) && acc(&t.running, 1/2) &&
	(!t.running ==> acc(&t.running, 1/2)) && t.failures >= 0
}

pred (t *Throttle) Ready() {
	acc(t.mu.LockP(), _) && t.mu.LockInv() == ThrottleInv{t}
}

pred (s *Slot) Token() {
	acc(s) && !s.done && s.t != nil && acc(s.t.Ready(), _) && acc(&s.t.running, 1/2) && s.t.running
}
@*/

// NewThrottle uses clock, or time.Now when nil.
// @ ensures res != nil && res.Ready()
func NewThrottle(clock func() time.Time) (res *Throttle) {
	if clock == nil {
		clock = time.Now
	}
	res = &Throttle{now: clock}
	// @ fold ThrottleInv{res}()
	// @ res.mu.SetInv(ThrottleInv{res})
	// @ fold res.Ready()
	return res
}

// @ requires d <= 4611686018427387904
// @ ensures d <= 0 ==> res == 0
// @ ensures d > 0 ==> res >= 1
// @ ensures res <= 4611686019
// @ decreases
func ceilSeconds(d time.Duration) (res int) {
	if d <= 0 {
		return 0
	}
	return int((d + time.Second - 1) / time.Second)
}

// RetryAfter is the remaining backoff in whole seconds.
// @ requires acc(t.Ready(), _)
// @ ensures res >= 0
func (t *Throttle) RetryAfter() (res int) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	wait := t.until.Sub(t.clock())
	// @ assume wait <= 4611686018427387904
	res = ceilSeconds(wait)
	// @ fold ThrottleInv{t}()
	return res
}

// Busy reports a running attempt.
// @ requires acc(t.Ready(), _)
func (t *Throttle) Busy() (res bool) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	res = t.running
	// @ fold ThrottleInv{t}()
	return res
}

// Slot is held for the duration of one attempt.
type Slot struct {
	t    *Throttle
	done bool
}

// Acquire claims the single flight slot.
// @ requires acc(t.Ready(), _)
// @ ensures aerr == nil ==> res != nil && res.Token()
// @ ensures aerr != nil ==> res == nil && acc(aerr) && (aerr.status == http.StatusConflict || aerr.status == http.StatusTooManyRequests)
// @ ensures wasRunning ==> aerr != nil && aerr.status == http.StatusConflict
// @ ensures !wasRunning && gWait > 0 ==> aerr != nil && aerr.status == http.StatusTooManyRequests && aerr.retryAfter >= 1
// @ ensures aerr == nil ==> !wasRunning && gWait <= 0
func (t *Throttle) Acquire() (res *Slot, aerr *apiError /*@, ghost wasRunning bool, ghost gWait time.Duration @*/) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	if t.running {
		// @ fold ThrottleInv{t}()
		return nil, reject(http.StatusConflict, "An unlock attempt is already running.") /*@, true, 0 @*/
	}
	wait := t.until.Sub(t.clock())
	if wait > 0 {
		// @ assume wait <= 4611686018427387904
		s := ceilSeconds(wait)
		// @ fold ThrottleInv{t}()
		return nil, &apiError{status: http.StatusTooManyRequests, retryAfter: s,
			msg: fmt.Sprintf("Too many failed unlock attempts; retry in %d seconds.", s)} /*@, false, wait @*/
	}
	t.running = true
	res = &Slot{t: t}
	// @ fold ThrottleInv{t}()
	// @ fold acc(t.Ready(), _)
	// @ fold res.Token()
	return res, nil /*@, false, wait @*/
}

// Release ends the attempt and updates the backoff.
// @ requires s.Token()
func (s *Slot) Release(succeeded bool) {
	// @ unfold s.Token()
	if s.done {
		panic("unlockapi: slot released twice")
	}
	s.done = true
	t := s.t
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	t.running = false
	if succeeded {
		t.failures = 0
		t.until = time.Time{}
		// @ fold ThrottleInv{t}()
		return
	}
	t.failures++
	t.until = t.clock().Add(backoff(t.failures))
	// @ fold ThrottleInv{t}()
}

// @ ghost
// @ requires n >= 0
// @ pure
// @ decreases n
// @ func pow2(n int) int { return n == 0 ? 1 : 2 * pow2(n-1) }

// @ requires failures >= 1
// @ ensures FailureBackoffBase <= res && res <= FailureBackoffMax
// @ ensures failures <= 6 ==> res == FailureBackoffBase * time.Duration(pow2(failures-1))
// @ ensures failures >= 7 ==> res == FailureBackoffMax
// @ decreases
func backoff(failures int) (res time.Duration) {
	// @ assert 0 < FailureBackoffBase && 32*FailureBackoffBase <= FailureBackoffMax && FailureBackoffMax <= 4611686018427387904
	switch failures {
	case 1:
		// @ assert pow2(0) == 1
		return FailureBackoffBase
	case 2:
		// @ assert pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 2 * FailureBackoffBase
	case 3:
		// @ assert pow2(2) == 2 * pow2(1) && pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 4 * FailureBackoffBase
	case 4:
		// @ assert pow2(3) == 2 * pow2(2) && pow2(2) == 2 * pow2(1) && pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 8 * FailureBackoffBase
	case 5:
		// @ assert pow2(4) == 2 * pow2(3) && pow2(3) == 2 * pow2(2) && pow2(2) == 2 * pow2(1) && pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 16 * FailureBackoffBase
	case 6:
		// @ assert pow2(5) == 2 * pow2(4) && pow2(4) == 2 * pow2(3) && pow2(3) == 2 * pow2(2) && pow2(2) == 2 * pow2(1) && pow2(1) == 2 * pow2(0) && pow2(0) == 1
		return 32 * FailureBackoffBase
	}
	return FailureBackoffMax
}

// @ trusted
// @ preserves acc(&t.now, 1/2)
// @ decreases _
func (t *Throttle) clock() time.Time { return t.now() }

// Server is the HTTP handler.
type Server struct {
	Host      *Host
	Activator Activator
	Throttle  *Throttle
}

type statusDocument struct {
	Busy              bool `json:"busy"`
	Locked            bool `json:"locked"`
	RetryAfterSeconds int  `json:"retryAfterSeconds"`
	SetupComplete     bool `json:"setupComplete"`
}

type unlockedDocument struct {
	Locked   bool `json:"locked"`
	Unlocked bool `json:"unlocked"`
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

// ServeHTTP routes the two endpoints.
// @ requires acc(s.Mem(), _)
// @ requires w != nil && acc(r, _) && r.URL != nil && acc(r.URL, _) && r.Body != nil
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// @ unfold acc(s.Mem(), _)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/unlock/api/status" && r.URL.RawQuery == "":
		writeJSON(w, http.StatusOK, statusDocument{
			Busy: s.Throttle.Busy(), Locked: s.Host.Locked(),
			RetryAfterSeconds: s.Throttle.RetryAfter(), SetupComplete: s.Host.SetupComplete(),
		}, 0)
	case r.Method == http.MethodPost && r.URL.Path == "/unlock/api/activate" && r.URL.RawQuery == "":
		s.activate(w, r)
	default:
		writeError(w, reject(http.StatusNotFound, "Not found"))
	}
}

// @ requires acc(s.Mem(), _)
// @ requires w != nil && acc(r, _) && r.Body != nil
func (s *Server) activate(w http.ResponseWriter, r *http.Request) {
	// @ unfold acc(s.Mem(), _)
	session, aerr /*@, originOK, nUsers, nGroups, groupsOK @*/ := authorize(r)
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
	setupComplete := s.Host.SetupComplete()
	if !setupComplete {
		writeError(w, reject(http.StatusConflict, "First-start setup is not complete."))
		return
	}
	locked := s.Host.Locked()
	if !locked {
		writeJSON(w, http.StatusOK, unlockedDocument{Locked: false, Unlocked: true}, 0)
		return
	}
	slot, aerr /*@, wasRunning, wait @*/ := s.Throttle.Acquire()
	if aerr != nil {
		writeError(w, aerr)
		return
	}
	// @ assert originOK && groupsOK && setupComplete && locked && slot.Token()
	// @ unfold acc(s.Host.Mem(), _)
	s.Host.Log.Notice(fmt.Sprintf("nas-unlock-api: unlock attempt by Authentik user %q", session.User()))
	// The activation must finish even if the browser disconnects.
	result := s.Activator.Activate(context.WithoutCancel(r.Context()), req.Password())
	req.Destroy()
	slot.Release(result.Outcome == Activated)
	switch result.Outcome {
	case Activated:
		s.Host.Log.Notice(fmt.Sprintf("nas-unlock-api: unlocked by Authentik user %q", session.User()))
		writeJSON(w, http.StatusOK, unlockedDocument{Locked: false, Unlocked: true}, 0)
	case WrongPassword, RolledBack, TimedOut:
		s.Host.RestoreLockedIdentity(context.WithoutCancel(r.Context()))
		writeError(w, reject(result.Outcome.status(), result.message()))
	}
}

// PeerListener admits only Unix-socket peers whose SO_PEERCRED uid is
// allowed, and at most MaxConnections at once; others are closed unread.
type PeerListener struct {
	Listener net.Listener
	Allowed  map[uint32]bool
	gate     chan struct{}
}

/*@
pred (l *PeerListener) Mem() {
	acc(l) && l.Listener != nil && l.Listener.Mem() && acc(l.Allowed, _)
}

(*PeerListener) implements net.Listener {
	(l *PeerListener) Accept() (c net.Conn, err error) {
		c, err = l.Accept()
	}

	(l *PeerListener) Close() (err error) {
		unfold l.Mem()
		err = l.Close()
		fold l.Mem()
	}

	(l *PeerListener) Addr() (a net.Addr) {
		unfold acc(l.Mem(), 1/1000)
		a = l.Addr()
		fold acc(l.Mem(), 1/1000)
	}
}
@*/

// Close closes the wrapped listener.
// @ requires l.Listener != nil && l.Listener.Mem()
// @ ensures l.Listener.Mem()
func (l PeerListener) Close() error { return l.Listener.Close() }

// Addr returns the wrapped listener's address.
// @ requires l.Listener != nil && acc(l.Listener.Mem(), 1/1000)
// @ ensures acc(l.Listener.Mem(), 1/1000)
func (l PeerListener) Addr() net.Addr { return l.Listener.Addr() }

// NewPeerListener wraps a Unix listener.
// @ requires l != nil && l.Mem() && acc(allowed, _)
// @ ensures res.Mem()
func NewPeerListener(l net.Listener, allowed map[uint32]bool) (res *PeerListener) {
	res = &PeerListener{Listener: l, Allowed: allowed, gate: make(chan struct{}, MaxConnections)}
	// @ fold res.Mem()
	return res
}

// @ trusted
// @ ensures ok ==> c != nil
// @ decreases _
func peerUID(c net.Conn) (uid uint32, ok bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var cred *syscall.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) // #nosec -- fd fits int
	}); err != nil || serr != nil {
		return 0, false
	}
	return cred.Uid, true
}

type gatedConn struct {
	Conn    net.Conn
	once    sync.Once
	release func()
}

/*@
pred (g *gatedConn) Mem() {
	acc(&g.Conn) && g.Conn != nil && g.Conn.Mem()
}
@*/

// @ requires g.Mem()
// @ requires forall i int :: 0 <= i && i < len(b) ==> acc(&b[i])
// @ ensures g.Mem()
// @ ensures forall i int :: 0 <= i && i < len(b) ==> acc(&b[i])
func (g *gatedConn) Read(b []byte) (n int, err error) {
	// @ unfold g.Mem()
	n, err = g.Conn.Read(b)
	// @ fold g.Mem()
	return n, err
}

// @ requires g.Mem()
// @ requires forall i int :: 0 <= i && i < len(b) ==> acc(&b[i], 1/1000)
// @ ensures g.Mem()
// @ ensures forall i int :: 0 <= i && i < len(b) ==> acc(&b[i], 1/1000)
func (g *gatedConn) Write(b []byte) (n int, err error) {
	// @ unfold g.Mem()
	n, err = g.Conn.Write(b)
	// @ fold g.Mem()
	return n, err
}

// @ requires acc(g.Mem(), 1/1000)
// @ ensures acc(g.Mem(), 1/1000)
func (g *gatedConn) LocalAddr() (a net.Addr) {
	// @ unfold acc(g.Mem(), 1/1000)
	a = g.Conn.LocalAddr()
	// @ fold acc(g.Mem(), 1/1000)
	return a
}

// @ requires acc(g.Mem(), 1/1000)
// @ ensures acc(g.Mem(), 1/1000)
func (g *gatedConn) RemoteAddr() (a net.Addr) {
	// @ unfold acc(g.Mem(), 1/1000)
	a = g.Conn.RemoteAddr()
	// @ fold acc(g.Mem(), 1/1000)
	return a
}

// @ requires g.Mem()
// @ ensures g.Mem()
func (g *gatedConn) SetDeadline(t time.Time) (err error) {
	// @ unfold g.Mem()
	err = g.Conn.SetDeadline(t)
	// @ fold g.Mem()
	return err
}

// @ requires g.Mem()
// @ ensures g.Mem()
func (g *gatedConn) SetReadDeadline(t time.Time) (err error) {
	// @ unfold g.Mem()
	err = g.Conn.SetReadDeadline(t)
	// @ fold g.Mem()
	return err
}

// @ requires g.Mem()
// @ ensures g.Mem()
func (g *gatedConn) SetWriteDeadline(t time.Time) (err error) {
	// @ unfold g.Mem()
	err = g.Conn.SetWriteDeadline(t)
	// @ fold g.Mem()
	return err
}

// @ trusted
// @ requires g.Mem()
// @ decreases _
func (g *gatedConn) Close() error {
	err := g.Conn.Close()
	g.once.Do(g.release)
	return err
}

// Accept returns the next admitted connection.
// @ requires l.Mem()
// @ ensures l.Mem()
// @ ensures err == nil ==> res != nil && res.Mem()
func (l *PeerListener) Accept() (res net.Conn, err error) {
	// @ unfold l.Mem()
	// @ invariant acc(l) && l.Listener != nil && l.Listener.Mem() && acc(l.Allowed, _)
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			// @ fold l.Mem()
			return nil, err
		}
		uid, ok := peerUID(c)
		if !ok || !l.Allowed[uid] {
			_ = c.Close()
			continue
		}
		// @ assert uid elem domain(l.Allowed) && l.Allowed[uid]
		g, ok := l.admit(c)
		if !ok {
			_ = c.Close()
			continue
		}
		// @ fold l.Mem()
		return g, nil
	}
}

// @ trusted
// @ preserves acc(&l.gate, 1/2)
// @ requires c.Mem()
// @ ensures ok ==> res != nil && res.Mem()
// @ ensures !ok ==> c.Mem()
// @ decreases _
func (l *PeerListener) admit(c net.Conn) (res net.Conn, ok bool) {
	select {
	case l.gate <- struct{}{}:
	default:
		return nil, false
	}
	return &gatedConn{Conn: c, release: func() { <-l.gate }}, true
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
