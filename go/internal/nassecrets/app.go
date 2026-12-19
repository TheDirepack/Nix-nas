// +gobra

// Package nassecrets implements the nas-secrets command: KeePassXC-backed
// secret initialization, activation into /run, and operator utilities.
package nassecrets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/config"
	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/keepass"
	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/txn"
)

// @ import "github.com/TheDirepack/Nix-nas/go/internal/hardening"

// Exit statuses of nas-secrets. The unlock API and setup interpret them.
const (
	ExitOK             txn.Exit = 0
	ExitFailure        txn.Exit = 1
	ExitUsage          txn.Exit = 2
	ExitRefused        txn.Exit = 70
	ExitServiceStart   txn.Exit = 71
	ExitServiceFailed  txn.Exit = 72
	ExitNotReady       txn.Exit = 73
	ExitNotActive      txn.Exit = 74
	ExitWrongPassword  txn.Exit = keepass.ExitWrongPassword
	ExitManualRecovery          = txn.ExitManualRecovery
	ExitHangup         txn.Exit = 129
	ExitInterrupt      txn.Exit = 130
	ExitTerminate      txn.Exit = 143
)

// Fail is an operator-facing failure with its exit status. The message is
// printed verbatim to stderr and never contains secret values.
type Fail struct {
	Code txn.Exit
	Msg  string
}

/*@
pred (f *Fail) ErrorMem() { acc(f, _) && 1 <= f.Code }

ghost
requires acc(f.ErrorMem(), _)
decreases
pure func (f *Fail) IsDuplicableMem() bool { return true }

ghost
preserves f.ErrorMem()
ensures f.IsDuplicableMem() == old(f.IsDuplicableMem())
ensures f.IsDuplicableMem() ==> f.ErrorMem()
decreases
func (f *Fail) Duplicate() {
	unfold f.ErrorMem()
	fold f.ErrorMem()
	fold f.ErrorMem()
}

ghost
requires acc(f.ErrorMem(), _)
decreases
pure func (f *Fail) code() txn.Exit { return unfolding acc(f.ErrorMem(), _) in f.Code }
@*/

// Error returns the operator-facing diagnostic for the requested exit status.
//
// @ preserves f.ErrorMem()
// @ ensures f.IsDuplicableMem() == old(f.IsDuplicableMem())
// @ decreases
func (f *Fail) Error() string { return /*@ unfolding f.ErrorMem() in @*/ f.Msg }

// @ *Fail implements error

// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ requires 1 <= code
// @ ensures res != nil && res.ErrorMem() && res.code() == code
// @ decreases
func fail(code txn.Exit, format string, args ...any) (res *Fail) {
	res = &Fail{Code: code, Msg: sprintf(format, args)}
	// @ fold res.ErrorMem()
	return res
}

// sprintf forwards a variadic argument list to fmt.Sprintf.
//
// @ trusted
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ ensures forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ decreases _
func sprintf(format string, args []any) string { return fmt.Sprintf(format, args...) }

// fprintln forwards a variadic argument list to fmt.Fprintf with a newline.
//
// @ trusted
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ ensures forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ decreases _
func fprintln(w io.Writer, format string, args []any) { _, _ = fmt.Fprintf(w, format+"\n", args...) }

// App carries the process context of one nas-secrets invocation.
type App struct {
	S   *config.Settings
	R   cmdexec.Runner
	In  *lineio.Stdin
	Out io.Writer
	Err io.Writer
	// Outcome is an optional machine-readable activation transaction stream.
	Outcome io.Writer
	HTTP    *http.Client
	// Escalates reports whether privileged commands go through sudo.
	Escalates bool
	UID, GID  int
}

/*@
pred (a *App) Inv() {
	acc(a, _) && acc(a.S, _) && ValidSettings(a.S) && (a.S.KeyFile != nil ==> acc(a.S.KeyFile, _)) &&
	a.R != nil && acc(a.R.Mem(), _) && a.In != nil && a.Out != nil && a.Err != nil && acc(hardening.DumpsDisabled(), _)
}

pred (a *App) StdinMem() {
	acc(&a.In, _) && a.In != nil && a.In.Mem()
}

ghost
requires acc(s, _)
decreases
pure func ValidSettings(s *config.Settings) bool {
	return s.Database.IsClean() && s.SecretRoot.IsClean() && s.RuntimeRoot.IsClean() &&
		s.LockFile.IsClean() && s.SetupState.IsClean() && s.V2SystemdState.IsClean() &&
		s.BootstrapAuthentikDir.IsClean() && s.AuthentikRuntimeEnvironmentFile.IsClean() &&
		s.AuthentikUnlockedEnvironmentFile.IsClean() && s.AuthentikRuntimeOutpostTokenFile.IsClean() &&
		s.AuthentikAPITokenFile.IsClean() && s.AuthentikRuntimeAPITokenFile.IsClean() &&
		s.OperationRunner.IsClean()
}
@*/

// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ requires acc(a.Inv(), _)
// @ decreases
func (a *App) say(format string, args ...any) {
	// @ unfold acc(a.Inv(), _)
	fprintln(a.Out, format, args)
}

// @ requires acc(a.Inv(), _)
// @ decreases
func (a *App) outcome(phase string) {
	// @ unfold acc(a.Inv(), _)
	if a.Outcome != nil {
		fprintln(a.Outcome, "%s", []any{phase})
	}
}

// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ requires acc(a.Inv(), _)
// @ decreases
func (a *App) warn(format string, args ...any) {
	// @ unfold acc(a.Inv(), _)
	fprintln(a.Err, format, args)
}

// @ requires acc(a.Inv(), _)
// @ ensures res != nil && acc(res, _) && res.Runner != nil && acc(res.Runner.Mem(), _) && (res.KeyFile != nil ==> acc(res.KeyFile, _))
// @ decreases
func (a *App) database() (res *keepass.Database) {
	// @ unfold acc(a.Inv(), _)
	return &keepass.Database{Path: a.S.Database, KeyFile: a.S.KeyFile, Group: a.S.Group, Runner: a.R}
}

// root runs a privileged command and converts a nonzero status to *Fail.
//
// @ requires ctx != nil && acc(a.Inv(), _) && acc(c.Inv(), _)
func (a *App) root(ctx context.Context, c cmdexec.Privileged) (err error) {
	// @ unfold acc(a.Inv(), _)
	res, err := a.R.RunRoot(ctx, c.Stderr(cmdexec.Inherit))
	if err != nil {
		return fail(ExitFailure, "%s: %v", c.Argv()[0], err)
	}
	if !res.OK() {
		return fail(statusOf(res.Code), "Command failed: %v (status %d)", c.Argv(), res.Code)
	}
	return nil
}

// rootOK runs a privileged predicate such as test or systemctl is-failed.
//
// @ requires ctx != nil && acc(a.Inv(), _) && acc(c.Inv(), _)
func (a *App) rootOK(ctx context.Context, c cmdexec.Privileged) bool {
	// @ unfold acc(a.Inv(), _)
	res, err := a.R.RunRoot(ctx, c)
	return err == nil && res.OK()
}

// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) rootTest(ctx context.Context, flag string, p syspath.Abs) bool {
	// @ unfold acc(a.Inv(), _)
	if !a.Escalates {
		if flag == "-L" {
			st, err := os.Lstat(p.String())
			return err == nil && st.Mode()&os.ModeSymlink != 0
		}
		st, err := os.Stat(p.String())
		return err == nil && (flag == "-e" || flag == "-f" && st.Mode().IsRegular())
	}
	return a.rootOK(ctx, cmdexec.Root(cmdexec.Test, cmdexec.Word(flag), p))
}

// @ requires ctx != nil && acc(a.Inv(), _) && p.IsClean()
func (a *App) removeFile(ctx context.Context, p syspath.Abs) (err error) {
	// @ unfold acc(a.Inv(), _)
	if !a.Escalates {
		return hostfs.Unlink(p)
	}
	return a.root(ctx, cmdexec.Root(cmdexec.Rm, cmdexec.Word("-f"), cmdexec.Word("--"), p))
}

// @ requires ctx != nil && acc(a.Inv(), _) && target.IsClean() && p.IsClean()
func (a *App) replaceLink(ctx context.Context, target, p syspath.Abs) (err error) {
	// @ unfold acc(a.Inv(), _)
	if !a.Escalates {
		return hostfs.ReplaceSymlink(target, p)
	}
	return a.root(ctx, cmdexec.Root(cmdexec.Ln, cmdexec.Word("-sfn"), cmdexec.Word("--"), target, p))
}

// @ ensures 1 <= res && res <= 255
// @ ensures 0 < code && code <= 255 ==> int(res) == code
// @ decreases
func statusOf(code int) (res txn.Exit) {
	if code <= 0 || code > 255 {
		return ExitFailure
	}
	return txn.Exit(code)
}

// lock takes the non-blocking nas-secrets flock for the process lifetime.
//
// @ requires acc(a.Inv(), _)
// @ ensures err == nil ==> f != nil && unix.Flocked()
// @ ensures err != nil ==> f == nil
func (a *App) lock() (f *os.File, err error) {
	// @ unfold acc(a.Inv(), _)
	path := a.S.LockFile.String()
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fail(ExitFailure, "Unable to open the NAS secret lock: %v", err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return nil, fail(ExitFailure, "Another NAS secret operation is already running.")
	}
	return os.NewFile(uintptr(fd), path), nil // #nosec G115 -- open succeeded
}

func isRegularFile(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	return st.Mode().IsRegular()
}

// @ requires acc(a.Inv(), _)
func (a *App) requireDatabase() (err error) {
	// @ unfold acc(a.Inv(), _)
	if !isRegularFile(a.S.Database.String()) {
		return fail(ExitFailure, "KeePassXC database not found: %s\nCreate or restore the KDBX database, then configure nas.secrets.keepassDatabase.", a.S.Database)
	}
	if a.S.KeyFile != nil {
		if !isRegularFile(a.S.KeyFile.String()) {
			return fail(ExitFailure, "KeePassXC key file not found: %s", *a.S.KeyFile)
		}
	}
	return nil
}

// PasswordSource selects how the KeePass password arrives.
type PasswordSource int

const (
	// FromTerminal prompts on stderr with echo disabled.
	FromTerminal PasswordSource = iota
	// FromStdin reads one bounded line from stdin.
	FromStdin
)

// unlock is prompt_unlock: read, bound, then verify with db-info.
//
// @ requires ctx != nil && acc(a.Inv(), _) && (src == FromTerminal || src == FromStdin)
// @ preserves a.StdinMem()
// @ ensures err == nil ==> sess != nil && sess.Mem()
func (a *App) unlock(ctx context.Context, src PasswordSource) (sess *keepass.Session, err error) {
	// @ unfold acc(a.Inv(), _)
	if err := a.requireDatabase(); err != nil {
		return nil, err
	}
	var raw secret.Secret
	// @ unfold a.StdinMem()
	switch src {
	case FromStdin:
		raw, err = a.In.Line()
		if errors.Is(err, secret.LineMissing) {
			// @ fold a.StdinMem()
			return nil, fail(ExitFailure, "Unable to read the KeePass database password from standard input.")
		}
	case FromTerminal:
		raw, err = a.In.Prompt("KeePass database password: ")
		if errors.Is(err, secret.LineMissing) {
			err = secret.LineEmpty
		}
	}
	// @ fold a.StdinMem()
	switch {
	case errors.Is(err, secret.LineEmpty):
		return nil, fail(ExitFailure, "%s", secret.ErrPasswordEmpty)
	case errors.Is(err, secret.LineTooLong):
		return nil, fail(ExitFailure, "%s", secret.ErrPasswordTooLong)
	case err != nil:
		return nil, fail(ExitFailure, "Unable to read the KeePass database password.")
	}
	pw, err := secret.NewKeePassPassword(raw)
	if err != nil {
		raw.Destroy()
		return nil, fail(ExitFailure, "%s", err)
	}
	sess, err = a.database().Unlock(ctx, pw)
	if err != nil {
		pw.Destroy()
		if errors.Is(err, keepass.ErrWrongPassword) {
			return nil, fail(ExitWrongPassword, "Unable to unlock the KeePassXC database.")
		}
		return nil, fail(ExitFailure, "Unable to run the KeePassXC command-line client.")
	}
	return sess, nil
}

// readStdinLine reads one further bounded line, e.g. a token after the
// password.
//
// @ requires acc(a.Inv(), _)
// @ preserves a.StdinMem()
// @ ensures err == nil ==> res.Mem()
func (a *App) readStdinLine(what string) (res secret.Secret, err error) {
	// @ unfold acc(a.Inv(), _)
	// @ unfold a.StdinMem()
	s, err := a.In.Line()
	// @ fold a.StdinMem()
	if err != nil {
		return secret.Secret{}, fail(ExitFailure, "Unable to read the %s.", what)
	}
	return s, nil
}

// @ requires acc(a.Inv(), _)
// @ preserves a.StdinMem()
func (a *App) expectEOF(context string) (err error) {
	// @ unfold acc(a.Inv(), _)
	// @ unfold a.StdinMem()
	err = a.In.ExpectEOF()
	// @ fold a.StdinMem()
	if err != nil {
		return fail(ExitFailure, "Unexpected extra input while %s.", context)
	}
	return nil
}
