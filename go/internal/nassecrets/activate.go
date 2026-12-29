// +gobra

// @ dup pkgInvariant len(identityUnits) == 3 && forall i int :: { &identityUnits[i] } 0 <= i && i < 3 ==> acc(&identityUnits[i], _)

package nassecrets

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/keepass"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/txn"
)

// Mode is the activation mode. It is sealed: only SetupMode and RuntimeMode
// exist, and only RuntimeMode can carry post-setup authority.
type Mode interface{ sealedMode() }

// SetupMode is activate-setup-stdin: first start, regenerated boot
// environment stays authoritative, explicit identity start sequence.
type SetupMode struct{}

// RuntimeMode is activate / activate-stdin.
type RuntimeMode struct{}

func (SetupMode) sealedMode()   {}
func (RuntimeMode) sealedMode() {}

var (
	unitAuthentik       = syspath.MustUnit("authentik.service")
	unitAuthentikWorker = syspath.MustUnit("authentik-worker.service")
	unitAuthentikMig    = syspath.MustUnit("authentik-migrate.service")
	unitCaddy           = syspath.MustUnit("caddy.service")
	unitPostgres        = syspath.MustUnit("postgresql.service")
	unitPostgresSetup   = syspath.MustUnit("postgresql-setup.service")
	unitOutpost         = syspath.MustUnit("nas-authentik-proxy-outpost.service")
	identityUnits       = []syspath.Unit{unitAuthentik, unitAuthentikWorker, unitCaddy}

	accRoot          = syspath.MustAccount("root")
	accAuthentik     = syspath.MustAccount("authentik")
	accGrafana       = syspath.MustAccount("grafana")
	accObservability = syspath.MustAccount("nas-observability")
)

// activation holds the state of one activate run.
type activation struct {
	a       *App
	mode    Mode
	post    *postSetup
	sess    *keepass.Session
	local   *os.Root
	localAt syspath.Abs
	files   []*staged
	outpost bool
	held    []secret.Holder
}

/*@
ghost
decreases
pure func validMode(m Mode) bool {
	return typeOf(m) == type[SetupMode] || typeOf(m) == type[RuntimeMode]
}

ghost
decreases
pure func runtimeMode(m Mode) bool { return typeOf(m) == type[RuntimeMode] }

pred (v *activation) ro() {
	acc(&v.a, _) && acc(&v.mode, _) && acc(&v.sess, _) && acc(&v.local, _) && acc(&v.localAt, _) &&
	v.a != nil && acc(v.a.Inv(), _) && validMode(v.mode) && v.sess != nil && v.local != nil && v.localAt.IsClean()
}

ghost
requires acc(v.ro(), _)
decreases
pure func (v *activation) session() *keepass.Session { return unfolding acc(v.ro(), _) in v.sess }

pred (v *activation) heldMem() {
	acc(&v.held) && (forall i int :: { &v.held[i] } 0 <= i && i < len(v.held) ==> acc(&v.held[i])) &&
	(forall s secret.Secret :: { s elem secret.HolderSecrets(seq(v.held)) } s elem secret.HolderSecrets(seq(v.held)) ==> s.Mem())
}

ghost
requires acc(v.heldMem(), _)
decreases
pure func (v *activation) heldSecrets() seq[secret.Secret] {
	return unfolding acc(v.heldMem(), _) in secret.HolderSecrets(seq(v.held))
}

pred (v *activation) filesMem() {
	acc(&v.files) && (forall i int :: { &v.files[i] } 0 <= i && i < len(v.files) ==> acc(&v.files[i]) && v.files[i] != nil) &&
	(forall s *staged :: { s elem seq(v.files) } s elem seq(v.files) ==> acc(s, _) && inTable(*s))
}

pred (v *activation) postMem() {
	acc(&v.post) && acc(&v.outpost) && acc(&v.mode, _) &&
	(v.post != nil ==> acc(v.post) && runtimeMode(v.mode))
}

ghost
requires acc(v.ro(), _)
decreases
pure func (v *activation) app() *App { return unfolding acc(v.ro(), _) in v.a }

ghost
requires acc(v.ro(), _)
decreases
pure func (v *activation) modeOf() Mode { return unfolding acc(v.ro(), _) in v.mode }
@*/

// @ ensures res != nil
// @ decreases
func formatFail(err error) (res error) { return fail(ExitFailure, "%s", err) }

// Activate is command_activate. It returns the process exit status.
//
// @ requires ctx != nil && acc(a.Inv(), _) && validMode(mode) && (src == FromTerminal || src == FromStdin)
// @ preserves a.StdinMem()
func (a *App) Activate(ctx context.Context, mode Mode, src PasswordSource) txn.Exit {
	a.outcome("pre-transaction")
	status := a.activate(ctx, mode, src)
	a.outcome("complete")
	return status
}

// asFail is errors.As for *Fail.
//
// @ trusted
// @ ensures ok ==> f != nil && f.ErrorMem()
// @ decreases _
func asFail(err error) (f *Fail, ok bool) {
	ok = errors.As(err, &f)
	return f, ok
}

// asSignal is errors.As for *SignalExit on the context cause.
//
// @ trusted
// @ ensures ok ==> sig != nil && sig.ErrorMem()
// @ decreases _
func asSignal(ctx context.Context) (sig *SignalExit, ok bool) {
	ok = errors.As(context.Cause(ctx), &sig)
	return sig, ok
}

// asStep is errors.As for *txn.StepError and yields its status.
//
// @ trusted
// @ decreases _
func asStep(err error) (code int, ok bool) {
	var step *txn.StepError
	if errors.As(err, &step) {
		return step.Code, true
	}
	return 0, false
}

// report prints an operator-facing failure and returns its status.
//
// @ requires acc(a.Inv(), _)
// @ requires ctx != nil
// @ ensures 1 <= res
func (a *App) report(ctx context.Context, err error) (res txn.Exit) {
	if f, ok := asFail(err); ok {
		// @ unfold f.ErrorMem()
		a.warn("%s", f.Msg)
		return f.Code
	}
	if ctx.Err() != nil {
		if sig, ok := asSignal(ctx); ok {
			// @ unfold sig.ErrorMem()
			// @ assert sig.Code == ExitHangup || sig.Code == ExitInterrupt || sig.Code == ExitTerminate
			return sig.Code
		}
		return ExitTerminate
	}
	if code, ok := asStep(err); ok {
		return statusOf(code)
	}
	return ExitFailure
}

// SignalExit is the cancellation cause for HUP/INT/TERM.
type SignalExit struct{ Code txn.Exit }

/*@
pred (s *SignalExit) ErrorMem() { acc(s, _) && (s.Code == ExitHangup || s.Code == ExitInterrupt || s.Code == ExitTerminate) }

ghost
requires acc(s.ErrorMem(), _)
decreases
pure func (s *SignalExit) IsDuplicableMem() bool { return true }

ghost
preserves s.ErrorMem()
ensures s.IsDuplicableMem() == old(s.IsDuplicableMem())
ensures s.IsDuplicableMem() ==> s.ErrorMem()
decreases
func (s *SignalExit) Duplicate() {
	unfold s.ErrorMem()
	fold s.ErrorMem()
	fold s.ErrorMem()
}
@*/

// Error reports the failure together with the recovery outcome.
//
// @ preserves s.ErrorMem()
// @ ensures s.IsDuplicableMem() == old(s.IsDuplicableMem())
// @ decreases
func (s *SignalExit) Error() string { return "interrupted by signal" }

// @ *SignalExit implements error

// @ requires acc(a.Inv(), _)
// @ ensures res == r.Status
func (a *App) finish(r txn.RolledBack) (res txn.Exit) {
	if !r.Complete {
		a.outcome("rollback-incomplete")
		a.warn("Secret activation failed and rollback was incomplete.")
	} else {
		a.outcome("rolled-back")
	}
	return r.Status
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ ensures err == nil ==> res.IsClean()
func (a *App) privateRuntimeBase(ctx context.Context) (res syspath.Abs, err error) {
	// @ unfold acc(a.Inv(), _)
	stagingRoot := a.S.RuntimeRoot.Join(syspath.MustName("staging"))
	user, err := syspath.NewName(strconv.Itoa(a.UID))
	if err != nil {
		return syspath.Abs{}, err
	}
	base := stagingRoot.Join(user)
	if !a.Escalates {
		if err := hostfs.Mkdir(stagingRoot, 0, 0, 0o711); err != nil {
			return syspath.Abs{}, err
		}
		if err := hostfs.Mkdir(base, a.UID, a.GID, 0o700); err != nil {
			return syspath.Abs{}, err
		}
	} else {
		if err := a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-d"), cmdexec.Word("-m"), cmdexec.Mode(0o711),
			cmdexec.Word("-o"), accRoot, cmdexec.Word("-g"), accRoot, stagingRoot)); err != nil {
			return syspath.Abs{}, err
		}
		if err := a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-d"), cmdexec.Word("-m"), cmdexec.Mode(0o700),
			cmdexec.Word("-o"), cmdexec.Int(a.UID), cmdexec.Word("-g"), cmdexec.Int(a.GID), base)); err != nil {
			return syspath.Abs{}, err
		}
	}
	var st /*@@@*/ unix.Stat_t
	if err := unix.Lstat(base.String(), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != a.UID || st.Mode&0o077 != 0 {
		return syspath.Abs{}, fail(ExitRefused, "Refusing to stage secrets: a private user runtime directory is unavailable: %s", base)
	}
	return base, nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ ensures err == nil ==> out.IsClean()
func (a *App) transactionDir(ctx context.Context) (out syspath.Abs, err error) {
	// @ unfold acc(a.Inv(), _)
	txRoot := a.S.RuntimeRoot.Join(syspath.MustName("transactions"))
	if !a.Escalates {
		if err := hostfs.Mkdir(txRoot, 0, 0, 0o700); err != nil {
			return syspath.Abs{}, err
		}
		dir, err := os.MkdirTemp(txRoot.String(), "transaction.")
		if err != nil {
			return syspath.Abs{}, err
		}
		return syspath.NewAbs(dir)
	}
	if err := a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-d"), cmdexec.Word("-m"), cmdexec.Mode(0o700),
		cmdexec.Word("-o"), accRoot, cmdexec.Word("-g"), accRoot, txRoot)); err != nil {
		return syspath.Abs{}, err
	}
	res, err := a.R.RunRoot(ctx, cmdexec.Root(cmdexec.Mktemp, cmdexec.Word("-d"),
		cmdexec.Word(txRoot.String()+"/transaction.XXXXXX")).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err != nil || !res.OK() {
		return syspath.Abs{}, fail(ExitFailure, "Unable to create the secret transaction directory.")
	}
	txDir, err := syspath.NewAbs(strings.TrimSuffix(string(res.Stdout), "\n"))
	if err != nil || txDir.Dir() != txRoot {
		return syspath.Abs{}, fail(ExitFailure, "mktemp returned an unexpected transaction directory.")
	}
	return txDir, nil
}

func removeStaging(dir string) { _ = os.RemoveAll(dir) }

func closeRoot(root *os.Root) {
	if root != nil {
		_ = root.Close()
	}
}

// @ requires v.heldMem()
func (v *activation) destroyHeld() {
	// @ unfold v.heldMem()
	held := v.held
	secret.DestroyAll(held...)
}

// @ requires acc(a.Inv(), _)
// @ ensures res != nil && acc(res.Mem(), _)
// @ decreases
func (a *App) txnFS() (res txn.FS) {
	// @ unfold acc(a.Inv(), _)
	if a.Escalates {
		fs := txn.PrivilegedFS{Runner: a.R}
		// @ fold fs.Mem()
		return fs
	}
	fs := txn.DirectFS{}
	// @ fold fs.Mem()
	return fs
}

// @ requires ctx != nil && acc(a.Inv(), _) && validMode(mode) && (src == FromTerminal || src == FromStdin)
// @ preserves a.StdinMem()
func (a *App) activate(ctx context.Context, mode Mode, src PasswordSource) txn.Exit {
	lock, err := a.lock()
	if err != nil {
		return a.report(ctx, err)
	}
	defer closeLock(lock)
	// @ assert unix.Flocked()
	sess, err := a.unlock(ctx, src)
	if err != nil {
		return a.report(ctx, err)
	}
	defer sess.Close()

	if _, err := a.sweepRuntime(ctx); err != nil {
		return a.report(ctx, err)
	}
	base, err := a.privateRuntimeBase(ctx)
	if err != nil {
		return a.report(ctx, err)
	}
	localDir, err := os.MkdirTemp(base.String(), "nas-secrets.")
	if err != nil {
		return a.report(ctx, fail(ExitFailure, "Unable to create the staging directory: %v", err))
	}
	defer removeStaging(localDir)
	localAt, err := syspath.NewAbs(localDir)
	if err != nil {
		return a.report(ctx, formatFail(err))
	}
	st, err := os.Lstat(localDir)
	dirModeOK := false
	if err == nil {
		dirModeOK = st.Mode().Perm() == 0o700
	}
	if !dirModeOK {
		return a.report(ctx, fail(ExitRefused, "Refusing to stage secrets: temporary directory is not mode 0700."))
	}
	localRoot, err := os.OpenRoot(localDir)
	// @ unfold acc(a.Inv(), _)
	if err != nil {
		return a.report(ctx, fail(ExitFailure, "Unable to open the staging directory: %v", err))
	}
	defer closeRoot(localRoot)

	txDir /*@@@*/, err := a.transactionDir(ctx)
	if err != nil {
		return a.report(ctx, err)
	}
	previous, err := syspath.NewName(previousTree)
	if err != nil {
		return a.report(ctx, formatFail(err))
	}
	plan, err := txn.NewPlan(a.S.SecretRoot, txDir.Join(syspath.MustName("new")), txDir.Join(previous), &txDir, a.S.ProtectedTarget)
	if err != nil {
		return a.report(ctx, formatFail(err))
	}
	fs := a.txnFS()
	// @ fold txn.PrivilegedSystemd{Runner: a.R}.Mem()
	tx, err := txn.Begin(ctx, fs, txn.PrivilegedSystemd{Runner: a.R}, a.Err, plan)
	if err != nil {
		// The transaction never owned the directory.
		_ = fs.RemoveAll(context.WithoutCancel(ctx), txDir)
		return a.report(ctx, err)
	}

	a.outcome("transaction-started")
	v := &activation{a: a, mode: mode, sess: sess, local: localRoot, localAt: localAt}
	// @ fold acc(v.ro(), 1/2)
	// @ fold v.heldMem()
	// @ fold v.filesMem()
	// @ fold v.postMem()
	defer v.destroyHeld()
	return v.execute(ctx, tx, plan.Stage())
}

// @ requires ctx != nil && tx != nil && tx.Token() && tx.Phase() == txn.PhaseInitialized && rootStage.IsClean()
// @ requires v.filesMem() && v.postMem()
// @ preserves acc(v.ro(), _) && v.heldMem() && acc(v.session().Mem(), 1/2)
func (v *activation) execute(ctx context.Context, tx *txn.Staged, rootStage syspath.Abs) txn.Exit {
	// @ unfold acc(v.ro(), _)
	a := v.a
	if err := v.prepare(ctx); err != nil {
		return a.finish(tx.Abort(a.report(ctx, err)))
	}
	if err := v.install(ctx, rootStage); err != nil {
		return a.finish(tx.Abort(a.report(ctx, err)))
	}
	// The regenerated database may still be migrating. Stopping the protected
	// target during a non-atomic Authentik migration can leave a partial schema.
	if _, setup := v.mode.(SetupMode); setup && !a.systemctl(ctx, unitArgs("start", nil, unitAuthentikMig)...) {
		return a.finish(tx.Abort(a.report(ctx, fail(ExitServiceStart, "Authentik migration failed before setup activation; inspect authentik-migrate.service."))))
	}
	swapped, err := tx.Swap(ctx)
	if err != nil {
		return a.finish(tx.Abort(a.report(ctx, err)))
	}
	if err := v.startServices(ctx, swapped); err != nil {
		return a.finish(swapped.Abort(a.report(ctx, err)))
	}
	a.outcome("committing")
	committed, cleanupErr := swapped.Commit(ctx)
	if cleanupErr != nil {
		a.outcome("commit-cleanup-failed")
		// @ assert ExitManualRecovery == 125
		return ExitManualRecovery
	}
	a.outcome("committed")
	if err := v.afterCommit(ctx, committed); err != nil {
		return a.report(ctx, err)
	}
	if err := a.storeLayout(ctx, v.sess); err != nil {
		a.warn("WARNING: the KeePassXC database has no current copy of the storage layout: %v", err)
	}
	a.say("Runtime service secrets activated. Authentik remains the identity source of truth.")
	return ExitOK
}
