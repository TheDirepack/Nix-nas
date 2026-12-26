// +gobra

package unlockapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/keepass"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const (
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

// Logger receives journal lines; it never receives secrets.
type Logger interface {
	Notice(msg string)
	// Unlock puts the end of an attempt of user into the audit log.
	Unlock(user string, succeeded bool)
}
