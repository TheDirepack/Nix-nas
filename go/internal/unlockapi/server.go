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
	// maxFailures is the count from which the backoff stays at its maximum.
	maxFailures = 7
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
	// ActivationFailed means activation failed before its transaction began.
	ActivationFailed
	// RecoveryRequired means the activation process reported manual recovery.
	RecoveryRequired
	// RolledBack means activation failed and nas-secrets rolled back.
	RolledBack
	// RollbackIncomplete means the transaction reported incomplete rollback.
	RollbackIncomplete
	// CommitCleanupFailed means the new tree was committed but cleanup failed.
	CommitCleanupFailed
	// TimedOut means activation exceeded its limit.
	TimedOut
)

// @ requires Activated <= o && o <= TimedOut
// @ ensures o == Activated || o == CommitCleanupFailed ==> res == http.StatusOK
// @ ensures o == WrongPassword ==> res == http.StatusUnauthorized
// @ ensures o == ActivationFailed || o == RecoveryRequired ==> res == http.StatusInternalServerError
// @ ensures o == RolledBack || o == RollbackIncomplete ==> res == http.StatusInternalServerError
// @ ensures o == TimedOut ==> res == http.StatusGatewayTimeout
// @ decreases
func (o Outcome) status() (res int) {
	switch o {
	case Activated, CommitCleanupFailed:
		return http.StatusOK
	case WrongPassword:
		return http.StatusUnauthorized
	case ActivationFailed, RecoveryRequired, RolledBack, RollbackIncomplete:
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
		return "The KeePass database could not be opened. Check the password; if it is right, the database or its key file is damaged or missing."
	case ActivationFailed:
		return fmt.Sprintf("Activation failed before the transaction began (status %d). Inspect the appliance journal or use the recovery console.", r.Code)
	case RecoveryRequired:
		return "Activation requires manual recovery. Inspect the appliance journal and use the recovery console."
	case RolledBack:
		return fmt.Sprintf("Activation failed (status %d) and was rolled back. "+
			"Inspect `journalctl -t nas-unlock-api` or unlock from the recovery console.", r.Code)
	case RollbackIncomplete:
		return "Activation failed and rollback was incomplete. Use the recovery console and inspect the appliance journal."
	case CommitCleanupFailed:
		return "The NAS is unlocked, but the activation could not finish its clean-up. Inspect the appliance journal."
	case TimedOut:
		return "Unlock timed out; the recovery state is unknown. Inspect the appliance journal and use the recovery console."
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
	c := cmdexec.New(h.NASSecrets, cmdexec.Word("activate-stdin-report")).
		WithTerminationGroup().WithStdin(secret.Lines(pw)).Stdout(cmdexec.Capture).Stderr(cmdexec.Capture)
	out, err := h.Runner.Run(runCtx, c)
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		h.Log.Notice("nas-unlock-api: nas-secrets activate-stdin timed out")
		return Result{Outcome: TimedOut}
	}
	if runCtx.Err() != nil {
		return Result{Outcome: RecoveryRequired}
	}
	if err == nil {
		if outcome, ok := activationReport(out.Stdout, out.Code); ok {
			if outcome == Activated {
				return Result{Outcome: outcome, Code: out.Code}
			}
		}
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
	if err == nil {
		if outcome, ok := activationReport(out.Stdout, out.Code); ok {
			return Result{Outcome: outcome, Code: out.Code}
		}
	}
	return Result{Outcome: RecoveryRequired, Code: out.Code}
}

// activationReport accepts only complete, internally consistent transaction streams.
// Missing reports, interruptions and unexpected output leave recovery unknown.
// @ preserves forall i int :: { &stdout[i] } 0 <= i && i < len(stdout) ==> acc(&stdout[i], _)
// @ ensures Activated <= res && res <= TimedOut
// @ ensures res == Activated ==> ok && code == 0
// @ ensures res == WrongPassword ==> ok && code == keepass.ExitWrongPassword
// @ ensures !ok ==> res == RecoveryRequired
func activationReport(stdout []byte, code int) (res Outcome, ok bool) {
	if code < 0 || code >= 128 {
		return RecoveryRequired, false
	}
	switch string(stdout) {
	case "pre-transaction\ncomplete\n":
		if code == keepass.ExitWrongPassword {
			return WrongPassword, true
		}
		if code != 0 && code != 125 {
			return ActivationFailed, true
		}
	case "pre-transaction\ntransaction-started\nrolled-back\ncomplete\n":
		if code != 0 && code != 125 {
			return RolledBack, true
		}
	case "pre-transaction\ntransaction-started\nrollback-incomplete\ncomplete\n":
		if code == 125 {
			return RollbackIncomplete, true
		}
	case "pre-transaction\ntransaction-started\ncommitting\ncommit-cleanup-failed\ncomplete\n":
		if code == 125 {
			return CommitCleanupFailed, true
		}
	case "pre-transaction\ntransaction-started\ncommitting\ncommitted\ncomplete\n":
		if code == 0 {
			return Activated, true
		}
		// The new secrets are live; only the work after the commit failed.
		return CommitCleanupFailed, true
	}
	return RecoveryRequired, false
}

// @ requires cancel != nil && cancel implements context.CancelSpec
// @ decreases _
func release(cancel context.CancelFunc) { cancel() /*@ as context.CancelSpec @*/ }

// RestoreLockedIdentity restarts the pre-unlock Authentik layer and Caddy, which
// a rolled-back activation stops through PartOf= on the protected target.
// @ requires acc(h.Mem(), _)
func (h *Host) RestoreLockedIdentity(ctx context.Context) {
	if !h.Locked() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer release(cancel)
	// @ unfold acc(h.Mem(), _)
	result, err := h.Runner.Run(ctx, cmdexec.New(h.Systemctl, cmdexec.Word("start"),
		syspath.MustUnit("authentik-worker.service"), syspath.MustUnit("authentik.service"),
		syspath.MustUnit("nas-authentik-proxy-outpost.service"), syspath.MustUnit("caddy.service")))
	if err != nil || !result.OK() {
		h.Log.Notice("nas-unlock-api: failed to restore locked identity services")
	}
}

// Throttle is single-flight activation with exponential delay after refused
// passwords. KDBX key derivation already slows each guess; this bounds how
// fast an authenticated session can drive guesses through root.
type Throttle struct {
	mu       sync.Mutex
	running  bool
	failures int
	until    time.Time
	// The answer to a failed attempt can get lost.
	lastFailure string
}

/*@
pred ThrottleInv(t *Throttle) {
	acc(&t.failures) && acc(&t.until) && acc(&t.lastFailure) && acc(&t.running, 1/2) &&
	(!t.running ==> acc(&t.running, 1/2)) && 0 <= t.failures && t.failures <= maxFailures
}

pred (t *Throttle) Ready() {
	acc(t.mu.LockP(), _) && t.mu.LockInv() == ThrottleInv{t}
}

pred (s *Slot) Token() {
	acc(s) && !s.done && s.t != nil && acc(s.t.Ready(), _) && acc(&s.t.running, 1/2) && s.t.running
}
@*/

// NewThrottle starts without any recorded failure.
// @ ensures res != nil && res.Ready()
func NewThrottle() (res *Throttle) {
	res = &Throttle{}
	// @ fold ThrottleInv{res}()
	// @ res.mu.SetInv(ThrottleInv{res})
	// @ fold res.Ready()
	return res
}

// remaining is the wait until a deadline in whole seconds. No backoff exceeds
// FailureBackoffMax, so a clock that stepped back cannot extend the wait.
//
// @ ensures wait <= 0 ==> res == 0
// @ ensures wait > 0 ==> 1 <= res
// @ ensures 0 <= res && res <= 300
// @ decreases
func remaining(wait time.Duration) (res int) {
	if wait <= 0 {
		return 0
	}
	if wait > FailureBackoffMax {
		wait = FailureBackoffMax
	}
	return ceilSeconds(wait)
}

// @ requires 0 < d && d <= FailureBackoffMax
// @ ensures 1 <= res && res <= 300
// @ decreases
func ceilSeconds(d time.Duration) (res int) {
	return int((d + time.Second - 1) / time.Second)
}

// RetryAfter is the remaining backoff in whole seconds.
// @ requires acc(t.Ready(), _)
// @ ensures 0 <= res && res <= 300
func (t *Throttle) RetryAfter(now time.Time) (res int) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	res = remaining(t.until.Sub(now))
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

// SetLastFailure keeps the reason of a failed attempt for the page, which can
// lose the answer: an unlock restarts the sign-in service.
// @ requires acc(t.Ready(), _)
func (t *Throttle) SetLastFailure(reason string) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	t.lastFailure = reason
	// @ fold ThrottleInv{t}()
}

// LastFailure is the reason of the last failed attempt.
// @ requires acc(t.Ready(), _)
func (t *Throttle) LastFailure() (res string) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	res = t.lastFailure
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
// @ ensures !wasRunning && gWait > 0 ==> aerr != nil && aerr.status == http.StatusTooManyRequests && 1 <= aerr.retryAfter && aerr.retryAfter <= 300
// @ ensures aerr == nil ==> !wasRunning && gWait <= 0
func (t *Throttle) Acquire(now time.Time) (res *Slot, aerr *apiError /*@, ghost wasRunning bool, ghost gWait time.Duration @*/) {
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	if t.running {
		// @ fold ThrottleInv{t}()
		return nil, reject(http.StatusConflict, "An unlock attempt is already running.") /*@, true, 0 @*/
	}
	wait := t.until.Sub(now)
	if wait > 0 {
		s := remaining(wait)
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
func (s *Slot) Release(succeeded bool, now time.Time) {
	s.finish(true, succeeded, now)
}

// @ requires s.Token()
func (s *Slot) abandon() {
	s.finish(false, false, time.Time{})
}

// @ requires s.Token()
func (s *Slot) finish(attempted, succeeded bool, now time.Time) {
	// @ unfold s.Token()
	t := s.t
	// @ unfold acc(t.Ready(), _)
	t.mu.Lock()
	defer t.mu.Unlock()
	// @ unfold ThrottleInv{t}()
	if s.done {
		// @ fold ThrottleInv{t}()
		return
	}
	s.done = true
	t.running = false
	if !attempted {
		// @ fold ThrottleInv{t}()
		return
	}
	if succeeded {
		t.failures = 0
		t.until = time.Time{}
		// @ fold ThrottleInv{t}()
		return
	}
	if t.failures < maxFailures {
		t.failures++
	}
	t.until = now.Add(backoff(t.failures))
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

// connectionCount limits concurrent connections.
type connectionCount struct {
	mu sync.Mutex
	n  int
}

/*@
pred countInv(c *connectionCount) { acc(&c.n) && 0 <= c.n && c.n <= MaxConnections }

pred (c *connectionCount) Ready() {
	acc(c.mu.LockP(), _) && c.mu.LockInv() == countInv{c}
}
@*/

// @ ensures res != nil && res.Ready()
func newConnectionCount() (res *connectionCount) {
	res = &connectionCount{}
	// @ fold countInv{res}()
	// @ res.mu.SetInv(countInv{res})
	// @ fold res.Ready()
	return res
}

// enter claims a place unless MaxConnections are in use.
//
// @ requires acc(c.Ready(), _)
// @ ensures ok == (taken < MaxConnections)
func (c *connectionCount) enter() (ok bool /*@, ghost taken int @*/) {
	// @ unfold acc(c.Ready(), _)
	c.mu.Lock()
	defer c.mu.Unlock()
	// @ unfold countInv{c}()
	// @ taken = c.n
	ok = c.n < MaxConnections
	if ok {
		c.n++
	}
	// @ fold countInv{c}()
	return ok /*@, taken @*/
}

// @ requires acc(c.Ready(), _)
func (c *connectionCount) leave() {
	// @ unfold acc(c.Ready(), _)
	c.mu.Lock()
	defer c.mu.Unlock()
	// @ unfold countInv{c}()
	if c.n > 0 {
		c.n--
	}
	// @ fold countInv{c}()
}

// PeerListener admits only Unix-socket peers whose SO_PEERCRED uid is
// allowed, and at most MaxConnections at once; others are closed unread.
type PeerListener struct {
	Listener net.Listener
	Allowed  map[uint32]bool
	open     *connectionCount
}

/*@
pred (l *PeerListener) Mem() {
	acc(l) && l.Listener != nil && l.Listener.Mem() && acc(l.Allowed, _) && l.open != nil && acc(l.open.Ready(), _)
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
	res = &PeerListener{Listener: l, Allowed: allowed, open: newConnectionCount()}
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
	Conn net.Conn
	open *connectionCount
	// mu guards closed: net/http may close a connection more than once.
	mu     sync.Mutex
	closed bool
}

/*@
pred closedInv(g *gatedConn) { acc(&g.closed) }

pred (g *gatedConn) Mem() {
	acc(&g.Conn) && g.Conn != nil && g.Conn.Mem() && acc(&g.open, _) && g.open != nil && acc(g.open.Ready(), _) &&
	acc(g.mu.LockP(), _) && g.mu.LockInv() == closedInv{g}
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

// Close frees the connection's place on the first call only.
//
// @ requires g.Mem()
func (g *gatedConn) Close() error {
	// @ unfold g.Mem()
	if g.firstClose() {
		g.open.leave()
	}
	return g.Conn.Close()
}

// @ requires acc(g.mu.LockP(), _) && g.mu.LockInv() == closedInv{g}
func (g *gatedConn) firstClose() (first bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// @ unfold closedInv{g}()
	first = !g.closed
	g.closed = true
	// @ fold closedInv{g}()
	return first
}

// Accept returns the next admitted connection.
// @ requires l.Mem()
// @ ensures l.Mem()
// @ ensures err == nil ==> res != nil && res.Mem()
func (l *PeerListener) Accept() (res net.Conn, err error) {
	// @ unfold l.Mem()
	// @ invariant acc(l) && l.Listener != nil && l.Listener.Mem() && acc(l.Allowed, _) && l.open != nil && acc(l.open.Ready(), _)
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
		g, ok := admit(l.open, c)
		if !ok {
			_ = c.Close()
			continue
		}
		// @ fold l.Mem()
		return g, nil
	}
}

// @ requires open != nil && acc(open.Ready(), _)
// @ requires c != nil && c.Mem()
// @ ensures ok ==> res != nil && res.Mem()
// @ ensures !ok ==> c.Mem()
func admit(open *connectionCount, c net.Conn) (res net.Conn, ok bool) {
	entered /*@, taken @*/ := open.enter()
	if !entered {
		return nil, false
	}
	g := &gatedConn{Conn: c, open: open}
	// @ fold closedInv{g}()
	// @ g.mu.SetInv(closedInv{g})
	// @ fold g.Mem()
	return g, true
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
