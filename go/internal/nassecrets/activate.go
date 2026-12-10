// +gobra

// @ dup pkgInvariant len(identityUnits) == 3 && forall i int :: { &identityUnits[i] } 0 <= i && i < 3 ==> acc(&identityUnits[i], _)

package nassecrets

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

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

// postSetup is evidence that first-start setup completed. Only
// detectPostSetup constructs it and only RuntimeMode calls that, so setup
// activation cannot rotate the boot key, link the unlocked environment or
// retire boot-side credentials.
type postSetup struct {
	retireBootEnvironment bool
}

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

// @ requires ctx != nil && acc(a.Inv(), _)
// @ ensures res != nil ==> acc(res) && !res.retireBootEnvironment
func (a *App) detectPostSetup(ctx context.Context, _ RuntimeMode) (res *postSetup) {
	// @ unfold acc(a.Inv(), _)
	if !a.rootTest(ctx, "-e", a.S.SetupState) {
		return nil
	}
	return &postSetup{}
}

// staged is one file in the user-private staging directory and its
// root-owned destination.
type staged struct {
	dir, name    string
	owner, group syspath.Account
}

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

ghost
opaque
decreases
pure func inTable(f staged) bool {
	return (f.dir == "authentik" && f.name == "environment" && f.owner == accAuthentik && f.group == accAuthentik) ||
		(f.dir == "authentik" && (f.name == "api-token" || f.name == "outpost-token" || f.name == "bootstrap-token") && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "state" && f.name == "bundle-signing-key" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "" && f.name == "authentik-token-warning" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "observability" && f.name == "grafana-secret-key" && f.owner == accGrafana && f.group == accGrafana) ||
		(f.dir == "observability" && f.name == "ntfy-environment" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "observability" && (f.name == "ntfy-topic" || f.name == "ntfy-admin-password") && f.owner == accObservability && f.group == accObservability) ||
		(f.dir == "power" && f.name == "nut-webgui-server-key" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "zfs" && f.name == "dataset-key" && f.owner == accRoot && f.group == accRoot) ||
		(f.dir == "vaultwarden" && f.name == "environment" && f.owner == accRoot && f.group == accRoot)
}

ghost
decreases
pure func validHolder(name string, h secret.Holder) bool {
	return h != nil &&
		((name == "environment" || name == "ntfy-environment") ==> typeOf(h) == type[secret.Secret]) &&
		(!(name == "environment" || name == "ntfy-environment") ==>
			(typeOf(h) == type[secret.HexKey] || typeOf(h) == type[secret.Atom] ||
				typeOf(h) == type[secret.NtfyTopic] || typeOf(h) == type[secret.Opaque]))
}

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

// @ requires h != nil && h.Inner().Mem()
// @ preserves v.heldMem()
// @ ensures h.Inner() elem v.heldSecrets()
// @ ensures forall s secret.Secret :: { s elem old(v.heldSecrets()) } s elem old(v.heldSecrets()) ==> s elem v.heldSecrets()
// @ decreases
func (v *activation) keep(h secret.Holder) {
	// @ unfold v.heldMem()
	// @ ghost prev := seq(v.held)
	// @ secret.ExtendHolderSecrets(prev, h)
	v.held = append( /*@ perm(1/2), @*/ v.held, h)
	// @ assert seq(v.held) == prev ++ seq[secret.Holder]{ h }
	// @ fold v.heldMem()
}

// stage writes a validated secret into the private staging tree.
//
// @ requires acc(v.ro(), _)
// @ requires inTable(staged{dir: dir, name: name, owner: owner, group: group}) && validHolder(name, h)
// @ preserves acc(v.heldMem(), 1/16) && v.filesMem()
// @ requires h != nil && h.Inner() elem v.heldSecrets()
func (v *activation) stage(dir, name string, h secret.Holder, owner, group syspath.Account) error {
	// @ unfold acc(v.ro(), _)
	// @ unfold acc(v.heldMem(), 1/16)
	err := secret.WriteNewPrivateFile(v.local, dir+"/"+name, h)
	// @ fold acc(v.heldMem(), 1/16)
	if err != nil {
		return fail(ExitFailure, "Unable to stage %s/%s: %v", dir, name, err)
	}
	entry := &staged{dir: dir, name: name, owner: owner, group: group}
	// @ assert inTable(*entry)
	// @ unfold v.filesMem()
	// @ ghost prev := seq(v.files)
	v.files = append( /*@ perm(1/2), @*/ v.files, entry)
	// @ assert seq(v.files) == prev ++ seq[*staged]{ entry }
	// @ fold v.filesMem()
	return nil
}

// @ requires ctx != nil && e.Valid()
// @ preserves acc(v.ro(), _) && v.heldMem() && acc(v.session().Mem(), 1/2)
// @ ensures err == nil ==> res elem v.heldSecrets()
// @ ensures forall x secret.Secret :: { x elem old(v.heldSecrets()) } x elem old(v.heldSecrets()) ==> x elem v.heldSecrets()
func (v *activation) fetch(ctx context.Context, e keepass.Entry) (res secret.Secret, err error) {
	// @ unfold acc(v.ro(), _)
	s, err := v.sess.Get(ctx, e)
	if err != nil {
		return secret.Secret{}, fail(ExitFailure, "%s", err)
	}
	v.keep(s)
	return s, nil
}

// @ requires ctx != nil && e.Valid()
// @ preserves acc(v.ro(), _) && v.heldMem() && acc(v.session().Mem(), 1/2)
// @ ensures err == nil ==> res elem v.heldSecrets()
// @ ensures forall x secret.Secret :: { x elem old(v.heldSecrets()) } x elem old(v.heldSecrets()) ==> x elem v.heldSecrets()
func (v *activation) optional(ctx context.Context, e keepass.Entry) (res secret.Secret, ok bool, err error) {
	// @ unfold acc(v.ro(), _)
	s, ok, err := v.sess.GetOptional(ctx, e)
	if err != nil {
		return secret.Secret{}, false, fail(ExitFailure, "%s", err)
	}
	v.keep(s)
	return s, ok, nil
}

// @ ensures res != nil
// @ decreases
func formatFail(err error) (res error) { return fail(ExitFailure, "%s", err) }

// Activate is command_activate. It returns the process exit status.
//
// @ requires ctx != nil && acc(a.Inv(), _) && validMode(mode) && (src == FromTerminal || src == FromStdin)
// @ preserves a.StdinMem()
func (a *App) Activate(ctx context.Context, mode Mode, src PasswordSource) txn.Exit {
	return a.activate(ctx, mode, src)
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
		a.warn("Secret activation failed and rollback was incomplete.")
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
	var held []secret.Holder = v.held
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
	plan, err := txn.NewPlan(a.S.SecretRoot, txDir.Join(syspath.MustName("new")), txDir.Join(syspath.MustName("previous")), &txDir, a.S.ProtectedTarget)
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
	v2Units, err := a.v2StartUnits(ctx)
	if err != nil {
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
	if err := v.startServices(ctx, swapped, v2Units); err != nil {
		return a.finish(swapped.Abort(a.report(ctx, err)))
	}
	committed, cleanupErr := swapped.Commit(ctx)
	if cleanupErr != nil {
		// @ assert ExitManualRecovery == 125
		return ExitManualRecovery
	}
	if err := v.afterCommit(ctx, committed); err != nil {
		return a.report(ctx, err)
	}
	a.say("Runtime service secrets activated. Authentik remains the identity source of truth.")
	return ExitOK
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.postMem() && acc(v.session().Mem(), 1/2)
func (v *activation) initStagingDirs(ctx context.Context) error {
	// @ unfold acc(v.ro(), _)
	a := v.a
	dirs := []string{"authentik", "vaultwarden", "zfs", "observability", "power", "state"}
	// @ invariant acc(v.ro(), _) && v.heldMem() && v.postMem() && acc(v.session().Mem(), 1/2)
	// @ invariant acc(&v.local, _) && v.local != nil
	// @ invariant forall i int :: { &dirs[i] } 0 <= i && i < len(dirs) ==> acc(&dirs[i])
	for _, d := range dirs {
		if err := v.local.Mkdir(d, 0o700); err != nil {
			return fail(ExitFailure, "Unable to create staging directory %s: %v", d, err)
		}
	}
	// @ unfold v.postMem()
	if rm, ok := v.mode.(RuntimeMode); ok {
		v.post = a.detectPostSetup(ctx, rm)
	}
	// @ fold v.postMem()
	// @ unfold acc(v.postMem(), 1/2)
	post := v.post
	// @ fold acc(v.postMem(), 1/2)
	if post != nil {
		if err := v.rotateBootKey(ctx, post); err != nil {
			return err
		}
	}
	return nil
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
// @ ensures forall x secret.Secret :: { x elem old(v.heldSecrets()) } x elem old(v.heldSecrets()) ==> x elem v.heldSecrets()
func (v *activation) prepareStateKey(ctx context.Context) error {
	rawState, err := v.fetch(ctx, keepass.StateBundleSigningKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	stateKey, err := secret.NewHexKey(rawState, 64, "State bundle signing key")
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "state", name: "bundle-signing-key", owner: accRoot, group: accRoot})
	return v.stage("state", "bundle-signing-key", stateKey, accRoot, accRoot)
}

// @ preserves acc(v.ro(), _) && v.filesMem()
func (v *activation) stageTokenWarning() error {
	// @ unfold acc(v.ro(), _)
	warning := secret.Join(secret.Lit("The Authentik runtime API token is still the bootstrap token. Create a scoped service-account token, store it with `nas-secrets set-authentik-token`, and activate secrets again.\n"))
	if err := secret.WriteNewPrivateFile(v.local, "authentik-token-warning", warning); err != nil {
		return fail(ExitFailure, "Unable to stage the token warning: %v", err)
	}
	entry := &staged{dir: "", name: "authentik-token-warning", owner: accRoot, group: accRoot}
	// @ assert reveal inTable(*entry)
	// @ unfold v.filesMem()
	// @ ghost prev := seq(v.files)
	v.files = append( /*@ perm(1/2), @*/ v.files, entry)
	// @ assert seq(v.files) == prev ++ seq[*staged]{ entry }
	// @ fold v.filesMem()
	v.a.warn("WARNING: Authentik runtime API token is still the bootstrap token.")
	return nil
}

type authentikRaw struct {
	key, bootToken, bootPassword, api, outpost secret.Secret
	hasBootToken, hasBootPassword, hasOutpost  bool
}

type authentikSecrets struct {
	key, bootToken secret.HexKey
	api, outpost   secret.Atom
	bootPassword   secret.Atom
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && acc(v.session().Mem(), 1/2)
// @ ensures err == nil ==> raw.key elem v.heldSecrets() && raw.bootToken elem v.heldSecrets() && raw.bootPassword elem v.heldSecrets() && raw.api elem v.heldSecrets() && raw.outpost elem v.heldSecrets()
func (v *activation) fetchAuthentik(ctx context.Context) (raw authentikRaw, err error) {
	raw.key, err = v.fetch(ctx, keepass.AuthentikSecretKey)
	if err != nil {
		return authentikRaw{}, err
	}
	raw.bootToken, raw.hasBootToken, err = v.optional(ctx, keepass.AuthentikBootstrapToken)
	if err != nil {
		return authentikRaw{}, err
	}
	raw.bootPassword, raw.hasBootPassword, err = v.optional(ctx, keepass.AuthentikBootstrapPassword)
	if err != nil {
		return authentikRaw{}, err
	}
	raw.api, err = v.fetch(ctx, keepass.AuthentikAPIToken)
	if err != nil {
		return authentikRaw{}, err
	}
	raw.outpost, raw.hasOutpost, err = v.optional(ctx, keepass.AuthentikOutpostToken)
	if err != nil {
		return authentikRaw{}, err
	}
	return raw, nil
}

// @ preserves acc(v.heldMem(), 1/16)
// @ requires raw.key elem v.heldSecrets() && raw.bootToken elem v.heldSecrets() && raw.bootPassword elem v.heldSecrets() && raw.api elem v.heldSecrets() && raw.outpost elem v.heldSecrets()
// @ ensures err == nil ==> res.key.Inner() == raw.key && res.api.Inner() == raw.api
// @ ensures err == nil && raw.hasOutpost ==> res.outpost.Inner() == raw.outpost
// @ ensures err == nil && (raw.hasBootToken || raw.hasBootPassword) ==> res.bootToken.Inner() == raw.bootToken && res.bootPassword.Inner() == raw.bootPassword
func (v *activation) validateAuthentik(raw authentikRaw) (res authentikSecrets, err error) {
	// @ unfold acc(v.heldMem(), 1/16)
	res.key, err = secret.NewHexKey(raw.key, 128, "Authentik secret key")
	if err != nil {
		// @ fold acc(v.heldMem(), 1/16)
		return authentikSecrets{}, formatFail(err)
	}
	res.api, err = secret.NewAtom(raw.api, "Authentik API token", 20, 4096)
	if err != nil {
		// @ fold acc(v.heldMem(), 1/16)
		return authentikSecrets{}, formatFail(err)
	}
	if raw.hasOutpost {
		if res.outpost, err = secret.NewAtom(raw.outpost, "Authentik outpost token", 20, 4096); err != nil {
			// @ fold acc(v.heldMem(), 1/16)
			return authentikSecrets{}, formatFail(err)
		}
	}
	if raw.hasBootToken || raw.hasBootPassword {
		if res.bootToken, err = secret.NewHexKey(raw.bootToken, 64, "Authentik bootstrap token"); err != nil {
			// @ fold acc(v.heldMem(), 1/16)
			return authentikSecrets{}, formatFail(err)
		}
		if res.bootPassword, err = secret.NewAtom(raw.bootPassword, "Authentik bootstrap password", 20, 4096); err != nil {
			// @ fold acc(v.heldMem(), 1/16)
			return authentikSecrets{}, formatFail(err)
		}
	}
	// @ fold acc(v.heldMem(), 1/16)
	return res, nil
}

// @ requires acc(v.ro(), _)
// @ preserves acc(v.heldMem(), 1/16)
// @ requires key.Inner() elem v.heldSecrets()
// @ requires hasBootToken ==> bootToken.Inner() elem v.heldSecrets() && bootPassword.Inner() elem v.heldSecrets()
// @ ensures res.Mem()
func (v *activation) buildAuthentikEnv(key secret.HexKey, hasBootToken bool, bootToken secret.HexKey, bootPassword secret.Atom) (res secret.Secret) {
	// @ unfold acc(v.ro(), _)
	// @ unfold acc(v.a.Inv(), _)
	// @ unfold acc(v.heldMem(), 1/16)
	if !hasBootToken {
		res = secret.Join(secret.Lit("AUTHENTIK_SECRET_KEY="), key, secret.Lit("\n"))
		// @ fold acc(v.heldMem(), 1/16)
		return res
	}
	env := []secret.Part{
		secret.Lit("AUTHENTIK_SECRET_KEY="), key, secret.Lit("\n"),
		secret.Lit("AUTHENTIK_BOOTSTRAP_TOKEN="), bootToken, secret.Lit("\n"),
		secret.Lit("AUTHENTIK_BOOTSTRAP_PASSWORD="), bootPassword, secret.Lit("\n"),
		secret.Lit("AUTHENTIK_BOOTSTRAP_EMAIL='" + v.a.S.BootstrapEmail.String() + "'\n"),
	}
	// @ assert forall i int :: { &env[i] } 0 <= i && i < len(env) ==> acc(&env[i], 1/2) && (env[i] != nil && !env[i].IsLit() ==> env[i].Inner() elem secret.HolderSecrets(seq(v.held)))
	// @ secret.PartSecretsSubset(seq(env), secret.HolderSecrets(seq(v.held)))
	res = secret.Join(env...)
	// @ fold acc(v.heldMem(), 1/16)
	return res
}

// @ requires acc(v.ro(), _)
// @ preserves acc(v.heldMem(), 1/8) && v.filesMem() && v.postMem()
// @ requires envFile.Inner() elem v.heldSecrets() && api.Inner() elem v.heldSecrets()
// @ requires hasOutpost ==> outpost.Inner() elem v.heldSecrets()
// @ requires hasBootToken ==> bootToken.Inner() elem v.heldSecrets()
func (v *activation) stageAuthentikFiles(envFile secret.Secret, api secret.Atom, hasOutpost bool, outpost secret.Atom, hasBootToken bool, bootToken secret.HexKey) error {
	if hasOutpost {
		// @ unfold v.postMem()
		v.outpost = true
		// @ fold v.postMem()
	}
	// @ assert reveal inTable(staged{dir: "authentik", name: "environment", owner: accAuthentik, group: accAuthentik})
	if err := v.stage("authentik", "environment", envFile, accAuthentik, accAuthentik); err != nil {
		return err
	}
	// @ assert reveal inTable(staged{dir: "authentik", name: "api-token", owner: accRoot, group: accRoot})
	if err := v.stage("authentik", "api-token", api, accRoot, accRoot); err != nil {
		return err
	}
	if hasOutpost {
		// @ assert reveal inTable(staged{dir: "authentik", name: "outpost-token", owner: accRoot, group: accRoot})
		if err := v.stage("authentik", "outpost-token", outpost, accRoot, accRoot); err != nil {
			return err
		}
	}
	if hasBootToken {
		// @ assert reveal inTable(staged{dir: "authentik", name: "bootstrap-token", owner: accRoot, group: accRoot})
		if err := v.stage("authentik", "bootstrap-token", bootToken, accRoot, accRoot); err != nil {
			return err
		}
	}
	return nil
}

// @ preserves acc(v.ro(), _) && acc(v.heldMem(), 1/8) && v.filesMem()
// @ requires hasBootToken ==> api.Inner() elem v.heldSecrets() && bootToken.Inner() elem v.heldSecrets()
func (v *activation) checkBootstrapTokenWarning(hasBootToken bool, api secret.Atom, bootToken secret.HexKey) error {
	// @ unfold acc(v.heldMem(), 1/8)
	sameToken := hasBootToken && api.Secret().Equal(bootToken.Secret())
	// @ fold acc(v.heldMem(), 1/8)
	if sameToken {
		return v.stageTokenWarning()
	}
	return nil
}

// prepare renders every runtime file into the private stage.
//
// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && v.postMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepare(ctx context.Context) error {
	if err := v.initStagingDirs(ctx); err != nil {
		return err
	}
	raw, err := v.fetchAuthentik(ctx)
	if err != nil {
		return err
	}
	ak, err := v.validateAuthentik(raw)
	if err != nil {
		return err
	}
	envFile := v.buildAuthentikEnv(ak.key, raw.hasBootToken, ak.bootToken, ak.bootPassword)
	v.keep(envFile)
	if err := v.stageAuthentikFiles(envFile, ak.api, raw.hasOutpost, ak.outpost, raw.hasBootToken, ak.bootToken); err != nil {
		return err
	}
	if err := v.prepareStateKey(ctx); err != nil {
		return err
	}
	if err := v.checkBootstrapTokenWarning(raw.hasBootToken, ak.api, ak.bootToken); err != nil {
		return err
	}
	return v.prepareOptional(ctx)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareGrafana(ctx context.Context) error {
	raw, err := v.fetch(ctx, keepass.GrafanaSecretKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	key, err := secret.NewAtom(raw, "Grafana secret key", 20, 4096)
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "observability", name: "grafana-secret-key", owner: accGrafana, group: accGrafana})
	return v.stage("observability", "grafana-secret-key", key, accGrafana, accGrafana)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareNtfy(ctx context.Context) error {
	rawPw, err := v.fetch(ctx, keepass.NtfyAdminPassword)
	if err != nil {
		return err
	}
	rawTopic, err := v.fetch(ctx, keepass.NtfyAlertTopic)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	pw, err := secret.NewAtom(rawPw, "ntfy administrator password", 20, 4096)
	if err != nil {
		// @ fold acc(v.heldMem(), 1/8)
		return formatFail(err)
	}
	topic, err := secret.NewNtfyTopic(rawTopic)
	if err != nil {
		// @ fold acc(v.heldMem(), 1/8)
		return formatFail(err)
	}
	hash, err := secret.Bcrypt(pw)
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	v.keep(hash)
	// @ unfold acc(v.heldMem(), 1/8)
	env := secret.Join(secret.Lit("NTFY_AUTH_USERS=admin:"), hash, secret.Lit(":admin\nNTFY_AUTH_DEFAULT_ACCESS=deny-all\nNTFY_ENABLE_LOGIN=true\n"))
	// @ fold acc(v.heldMem(), 1/8)
	v.keep(env)
	// @ assert reveal inTable(staged{dir: "observability", name: "ntfy-environment", owner: accRoot, group: accRoot})
	if err := v.stage("observability", "ntfy-environment", env, accRoot, accRoot); err != nil {
		return err
	}
	// @ assert reveal inTable(staged{dir: "observability", name: "ntfy-topic", owner: accObservability, group: accObservability})
	if err := v.stage("observability", "ntfy-topic", topic, accObservability, accObservability); err != nil {
		return err
	}
	// @ assert reveal inTable(staged{dir: "observability", name: "ntfy-admin-password", owner: accObservability, group: accObservability})
	return v.stage("observability", "ntfy-admin-password", pw, accObservability, accObservability)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareNutWeb(ctx context.Context) error {
	raw, err := v.fetch(ctx, keepass.NutWebguiServerKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	key, err := secret.NewOpaque(raw, "NUT Web GUI server key")
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "power", name: "nut-webgui-server-key", owner: accRoot, group: accRoot})
	return v.stage("power", "nut-webgui-server-key", key, accRoot, accRoot)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareZFS(ctx context.Context) error {
	raw, err := v.fetch(ctx, keepass.ZFSDatasetKey)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	key, err := secret.NewOpaque(raw, "ZFS dataset key")
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	// @ assert reveal inTable(staged{dir: "zfs", name: "dataset-key", owner: accRoot, group: accRoot})
	return v.stage("zfs", "dataset-key", key, accRoot, accRoot)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareVaultwarden(ctx context.Context) error {
	rawClient, err := v.fetch(ctx, keepass.VaultwardenOIDCClientSecret)
	if err != nil {
		return err
	}
	rawAdmin, err := v.fetch(ctx, keepass.VaultwardenAdmin)
	if err != nil {
		return err
	}
	// @ unfold acc(v.heldMem(), 1/8)
	client, err := secret.NewAtom(rawClient, "Vaultwarden OIDC client secret", 8, 4096)
	if err != nil {
		// @ fold acc(v.heldMem(), 1/8)
		return formatFail(err)
	}
	admin, err := secret.NewAtom(rawAdmin, "Vaultwarden administrator token", 8, 4096)
	if err != nil {
		// @ fold acc(v.heldMem(), 1/8)
		return formatFail(err)
	}
	hash, err := secret.Argon2idPHC(admin)
	// @ fold acc(v.heldMem(), 1/8)
	if err != nil {
		return formatFail(err)
	}
	v.keep(hash)
	// @ unfold acc(v.heldMem(), 1/8)
	env := secret.Join(secret.Lit("ADMIN_TOKEN='"), hash, secret.Lit("'\nSSO_CLIENT_SECRET='"), client, secret.Lit("'\n"))
	// @ fold acc(v.heldMem(), 1/8)
	v.keep(env)
	// @ assert reveal inTable(staged{dir: "vaultwarden", name: "environment", owner: accRoot, group: accRoot})
	return v.stage("vaultwarden", "environment", env, accRoot, accRoot)
}

// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.filesMem() && acc(v.session().Mem(), 1/2)
func (v *activation) prepareOptional(ctx context.Context) error {
	// @ unfold acc(v.ro(), _)
	// @ unfold acc(v.a.Inv(), _)
	f := v.a.S.Features
	if f.Observability && f.Grafana {
		if err := v.prepareGrafana(ctx); err != nil {
			return err
		}
	}
	if f.Ntfy {
		if err := v.prepareNtfy(ctx); err != nil {
			return err
		}
	}
	if f.NutWeb {
		if err := v.prepareNutWeb(ctx); err != nil {
			return err
		}
	}
	if f.ZFSEncryption {
		if err := v.prepareZFS(ctx); err != nil {
			return err
		}
	}
	if f.Vaultwarden {
		if err := v.prepareVaultwarden(ctx); err != nil {
			return err
		}
	}
	return nil
}

// rotateBootKey replaces the Authentik key that setup adopted from a
// plaintext first-boot file, before that file is retired. A symlinked
// runtime environment means this boot still uses the file.
//
// @ requires ctx != nil
// @ preserves acc(v.ro(), _) && v.heldMem() && v.postMem() && acc(v.session().Mem(), 1/2)
// @ requires unfolding v.postMem() in v.post == post && post != nil
// @ ensures unfolding v.postMem() in v.post == post
func (v *activation) rotateBootKey(ctx context.Context, post *postSetup) error {
	// @ unfold acc(v.ro(), _)
	// @ assert unfolding v.postMem() in runtimeMode(v.mode)
	a := v.a
	// @ unfold acc(a.Inv(), _)
	bootEnv := a.S.BootstrapAuthentikDir.Join(syspath.MustName("environment"))
	if !a.rootTest(ctx, "-e", bootEnv) || a.rootTest(ctx, "-L", a.S.AuthentikRuntimeEnvironmentFile) {
		return nil
	}
	var st /*@@@*/ unix.Stat_t
	if err := unix.Lstat(a.S.Database.String(), &st); err != nil {
		return fail(ExitFailure, "Unable to inspect the KeePassXC database: %v", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fail(ExitFailure, "The KeePassXC database is not a regular file: %s", a.S.Database)
	}
	uid, gid, mode := int(st.Uid), int(st.Gid), st.Mode&0o777

	if err := v.sess.EnsureGroup(ctx); err != nil {
		return formatFail(err)
	}
	key, err := secret.RandomHex(64)
	if err != nil {
		return formatFail(err)
	}
	v.keep(key)
	// @ unfold acc(v.heldMem(), 1/8)
	storeErr := v.sess.Store(ctx, keepass.AuthentikSecretKey, key)
	// @ fold acc(v.heldMem(), 1/8)
	if storeErr != nil {
		return formatFail(storeErr)
	}
	// KeePassXC saves by replacing the file; a root activation must not take
	// the database away from its administrator owner.
	if !a.Escalates {
		if err := hostfs.RestoreFileMetadata(a.S.Database, uid, gid, mode); err != nil {
			return err
		}
	} else {
		owner := cmdexec.Word(strconv.Itoa(uid) + ":" + strconv.Itoa(gid))
		if err := a.root(ctx, cmdexec.Root(cmdexec.Chown, cmdexec.Word("--"), owner, a.S.Database)); err != nil {
			return err
		}
		if err := a.root(ctx, cmdexec.Root(cmdexec.Chmod, cmdexec.Word("--"), cmdexec.Mode(mode), a.S.Database)); err != nil {
			return err
		}
	}
	// @ unfold v.postMem()
	post.retireBootEnvironment = true
	// @ fold v.postMem()
	a.say("Rotated the Authentik secret key held in KeePassXC; the first-boot copy will be removed.")
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _) && target.IsClean()
func (a *App) mkdirStage(ctx context.Context, target syspath.Abs, mode cmdexec.Mode, group syspath.Account) error {
	// @ unfold acc(a.Inv(), _)
	if !a.Escalates {
		gid, err := hostfs.GroupID(group)
		if err != nil {
			return err
		}
		return hostfs.Mkdir(target, 0, gid, uint32(mode))
	}
	return a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-d"), cmdexec.Word("-m"), mode,
		cmdexec.Word("-o"), accRoot, cmdexec.Word("-g"), group, target))
}

// @ requires ctx != nil && acc(a.Inv(), _) && rootStage.IsClean()
func (a *App) prepareStageDirs(ctx context.Context, rootStage syspath.Abs) error {
	// @ unfold acc(a.Inv(), _)
	f := a.S.Features
	if a.Escalates {
		if res, err := a.R.Run(ctx, cmdexec.New(cmdexec.Sudo, cmdexec.Word("-v")).Stderr(cmdexec.Inherit)); err != nil || !res.OK() {
			return fail(ExitFailure, "sudo authorization is unavailable.")
		}
	}
	if err := a.mkdirStage(ctx, rootStage, 0o711, accRoot); err != nil {
		return err
	}
	if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("authentik")), 0o750, accAuthentik); err != nil {
		return err
	}
	if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("state")), 0o700, accRoot); err != nil {
		return err
	}
	if f.Vaultwarden {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("vaultwarden")), 0o700, accRoot); err != nil {
			return err
		}
	}
	if f.ZFSEncryption {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("zfs")), 0o700, accRoot); err != nil {
			return err
		}
	}
	if f.Observability || f.Ntfy {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("observability")), 0o750, accObservability); err != nil {
			return err
		}
	}
	if f.NutWeb {
		if err := a.mkdirStage(ctx, rootStage.Join(syspath.MustName("power")), 0o700, accRoot); err != nil {
			return err
		}
	}
	return nil
}

// @ requires ctx != nil && acc(v.ro(), _) && rootStage.IsClean() && file != nil && acc(file, _) && inTable(*file)
func (v *activation) installFile(ctx context.Context, root *os.Root, rootStage syspath.Abs, file *staged) error {
	// @ unfold acc(v.ro(), _)
	a := v.a
	// @ assert inTable(*file)
	relative := file.name
	if file.dir != "" {
		relative = file.dir + "/" + file.name
	}
	if root != nil {
		uid, uidErr := hostfs.UserID(file.owner)
		gid, gidErr := hostfs.GroupID(file.group)
		if err := errors.Join(uidErr, gidErr); err != nil {
			return err
		}
		return secret.InstallPrivateFile(v.local, relative, root, relative, uid, gid, false)
	}
	st, err := v.local.Lstat(relative)
	isReg := false
	if err == nil {
		isReg = st.Mode().IsRegular()
	}
	if !isReg {
		return fail(ExitFailure, "Refusing to install a non-regular or symlink secret source: %s/%s", v.localAt, relative)
	}
	src, srcErr := syspath.NewAbs(v.localAt.String() + "/" + relative)
	dst, dstErr := syspath.NewAbs(rootStage.String() + "/" + relative)
	if err := errors.Join(srcErr, dstErr); err != nil {
		return err
	}
	return a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-m"), cmdexec.Mode(0o400),
		cmdexec.Word("-o"), file.owner, cmdexec.Word("-g"), file.group, cmdexec.Word("--"), src, dst))
}

// @ requires ctx != nil && acc(v.ro(), _) && acc(v.filesMem(), _) && rootStage.IsClean()
func (v *activation) install(ctx context.Context, rootStage syspath.Abs) error {
	// @ unfold acc(v.ro(), _)
	a := v.a
	// @ unfold acc(a.Inv(), _)
	if err := a.prepareStageDirs(ctx, rootStage); err != nil {
		return err
	}
	var root *os.Root
	if !a.Escalates {
		var err error
		root, err = hostfs.OpenRoot(rootStage)
		if err != nil {
			return err
		}
		defer closeRoot(root)
	}
	// @ unfold acc(v.filesMem(), _)
	files := v.files
	// @ ghost fs := seq(files)
	// @ invariant acc(v.ro(), _) && acc(a.Inv(), _)
	// @ invariant forall i int :: { &files[i] } 0 <= i && i < len(files) ==> acc(&files[i], _) && files[i] != nil
	// @ invariant seq(files) == fs
	// @ invariant forall s *staged :: { s elem fs } s elem fs ==> acc(s, _) && inTable(*s)
	for _, file := range files /*@ with i0 @*/ {
		// @ assert file == fs[i0] && file elem fs
		if err := v.installFile(ctx, root, rootStage, file); err != nil {
			return err
		}
	}
	if root != nil {
		return secret.InstallPrivateFile(nil, "", root, "ready", 0, 0, false)
	}
	return a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-m"), cmdexec.Mode(0o400), cmdexec.Word("-o"), accRoot,
		cmdexec.Word("-g"), accRoot, syspath.MustAbs("/dev/null"), rootStage.Join(syspath.MustName("ready"))))
}

// decodeV2State is the opaque JSON decoding step of v2StartUnits.
//
// @ trusted
// @ requires forall i int :: { &data[i] } 0 <= i && i < len(data) ==> acc(&data[i], _)
// @ ensures forall i int :: { &schemaVersion[i] } 0 <= i && i < len(schemaVersion) ==> acc(&schemaVersion[i])
// @ ensures forall i int :: { &startUnits[i] } 0 <= i && i < len(startUnits) ==> acc(&startUnits[i])
// @ decreases _
func decodeV2State(data []byte) (schemaVersion json.RawMessage, startUnits []string, err error) {
	var doc struct {
		SchemaVersion json.RawMessage `json:"schemaVersion"`
		StartUnits    []string        `json:"startUnits"`
	}
	err = json.Unmarshal(data, &doc)
	return doc.SchemaVersion, doc.StartUnits, err
}

// v2StartUnits reads the Managed Services V2 projection.
//
// @ requires ctx != nil && acc(a.Inv(), _)
// @ ensures err == nil ==> forall i int :: { &units[i] } 0 <= i && i < len(units) ==> acc(&units[i])
// @ ensures err == nil ==> forall i int :: { units[i] } 0 <= i && i < len(units) ==> units[i].IsValid()
// @ ensures err != nil ==> typeOf(err) == type[*Fail] && err.(*Fail).ErrorMem() && err.(*Fail).code() == ExitRefused
func (a *App) v2StartUnits(ctx context.Context) (units []syspath.Unit, err error) {
	// @ unfold acc(a.Inv(), _)
	if !a.rootTest(ctx, "-f", a.S.V2SystemdState) {
		var noUnits []syspath.Unit
		return noUnits, nil
	}
	runRes, runErr := a.R.RunRoot(ctx, cmdexec.Root(cmdexec.Cat, cmdexec.Word("--"), a.S.V2SystemdState).Stdout(cmdexec.Capture))
	if runErr != nil || !runRes.OK() {
		f := fail(ExitRefused, "Refusing to activate secrets: Managed Services V2 runtime state is malformed.")
		return nil, f
	}
	schemaVersion, startUnits, decodeErr := decodeV2State(runRes.Stdout)
	if decodeErr != nil || string(schemaVersion) != "1" || startUnits == nil {
		f := fail(ExitRefused, "Refusing to activate secrets: Managed Services V2 runtime state is malformed.")
		return nil, f
	}
	units = make([]syspath.Unit, 0, len(startUnits))
	// @ invariant forall i int :: { &startUnits[i] } 0 <= i && i < len(startUnits) ==> acc(&startUnits[i])
	// @ invariant forall i int :: { &units[i] } 0 <= i && i < len(units) ==> acc(&units[i])
	// @ invariant forall i int :: { units[i] } 0 <= i && i < len(units) ==> units[i].IsValid()
	for _, name := range startUnits {
		u, uerr := syspath.NewUnit(name)
		if uerr != nil {
			f := fail(ExitRefused, "Refusing to activate secrets: invalid V2 unit name: %s", name)
			return nil, f
		}
		units = append( /*@ perm(1/2), @*/ units, u)
	}
	return units, nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _) && args[i] != nil && args[i].ArgValid()
func (a *App) systemctl(ctx context.Context, args ...cmdexec.Arg) bool {
	// @ unfold acc(a.Inv(), _)
	var list []cmdexec.Arg = args
	res, err := a.R.RunRoot(ctx, cmdexec.Root(cmdexec.Systemctl, list...).Stderr(cmdexec.Inherit))
	return err == nil && res.OK()
}

// @ requires forall i int :: { &flags[i] } 0 <= i && i < len(flags) ==> acc(&flags[i], _)
// @ requires forall i int :: { &units[i] } 0 <= i && i < len(units) ==> acc(&units[i], _)
// @ ensures forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i]) && args[i] != nil && args[i].ArgValid()
// @ ensures len(args) == 1 + len(flags) + len(units)
// @ decreases
func unitArgs(verb string, flags []string, units ...syspath.Unit) (args []cmdexec.Arg) {
	args = []cmdexec.Arg{cmdexec.Word(verb)}
	// @ invariant forall i int :: { &flags[i] } 0 <= i && i < len(flags) ==> acc(&flags[i], _)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i]) && args[i] != nil && args[i].ArgValid()
	// @ invariant len(flags) > 0 ==> 0 <= k && k <= len(flags) && len(args) == 1 + k
	// @ invariant len(flags) == 0 ==> len(args) == 1
	// @ decreases len(flags) - k
	for _, f := range flags /*@ with k @*/ {
		args = append( /*@ perm(1/2), @*/ args, cmdexec.Word(f))
	}
	// @ invariant 0 <= i && i <= len(units)
	// @ invariant forall j int :: { &units[j] } 0 <= j && j < len(units) ==> acc(&units[j], _)
	// @ invariant forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j]) && args[j] != nil && args[j].ArgValid()
	// @ invariant len(args) == 1 + len(flags) + i
	// @ decreases len(units) - i
	for i := 0; i < len(units); i++ {
		args = append( /*@ perm(1/2), @*/ args, units[i])
	}
	return args
}

// startServices requires *txn.Swapped: no service is restarted against the
// previous tree.
//
// @ requires ctx != nil && acc(a.Inv(), _) && swapped != nil && runtimeMode(mode)
// @ preserves acc(swapped.Token(), 1/2)
func (post *postSetup) linkUnlockedEnvironment(ctx context.Context, a *App, swapped *txn.Swapped /*@, ghost mode Mode @*/) error {
	// @ unfold acc(a.Inv(), _)
	return a.replaceLink(ctx,
		a.S.SecretRoot.Join(syspath.MustName("authentik")).Join(syspath.MustName("environment")),
		a.S.AuthentikUnlockedEnvironmentFile)
}

// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) startSetupUnits(ctx context.Context) error {
	ignore := []string{"--job-mode=ignore-dependencies"}
	if !a.systemctl(ctx, unitArgs("start", nil, unitPostgres)...) ||
		!a.systemctl(ctx, unitArgs("start", nil, unitAuthentikMig)...) ||
		!a.systemctl(ctx, unitArgs("start", ignore, unitAuthentik)...) ||
		!a.systemctl(ctx, unitArgs("start", ignore, unitAuthentikWorker)...) ||
		!a.systemctl(ctx, unitArgs("start", ignore, unitCaddy)...) {
		return fail(ExitServiceStart, "Setup identity services failed to start; inspect systemctl --failed.")
	}
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
// @ requires forall i int :: { &v2[i] } 0 <= i && i < len(v2) ==> acc(&v2[i], _)
func (a *App) startRuntimeUnits(ctx context.Context, v2 []syspath.Unit) error {
	// @ unfold acc(a.Inv(), _)
	if !a.systemctl(ctx, unitArgs("try-restart", nil, unitAuthentikWorker, unitAuthentik)...) {
		return fail(ExitServiceStart, "Authentik failed to restart with the KeePassXC environment; inspect systemctl --failed.")
	}
	if !a.systemctl(ctx, cmdexec.Word("start"), a.S.ProtectedTarget) {
		return fail(ExitServiceStart, "Protected service target failed to start; inspect systemctl --failed.")
	}
	// Target activation does not pull V2-owned units; start only the
	// current projection once the secret gates hold.
	// @ invariant acc(a.Inv(), _)
	// @ invariant forall i int :: { &v2[i] } 0 <= i && i < len(v2) ==> acc(&v2[i], _)
	for _, u := range v2 {
		if !a.systemctl(ctx, cmdexec.Word("start"), u) {
			return fail(ExitServiceStart, "Managed Services V2 unit failed to start: %s", u)
		}
	}
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) verifyIdentityUnits(ctx context.Context) error {
	// @ openDupPkgInv
	// @ invariant acc(a.Inv(), _)
	// @ invariant forall i int :: { &identityUnits[i] } 0 <= i && i < len(identityUnits) ==> acc(&identityUnits[i], _)
	for _, u := range identityUnits {
		if a.rootOK(ctx, cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("is-failed"), cmdexec.Word("--quiet"), u)) {
			return fail(ExitServiceFailed, "Protected service entered the failed state: %s", u)
		}
	}
	if err := a.waitReady(ctx); err != nil {
		return err
	}
	// @ invariant acc(a.Inv(), _)
	// @ invariant forall i int :: { &identityUnits[i] } 0 <= i && i < len(identityUnits) ==> acc(&identityUnits[i], _)
	for _, u := range identityUnits {
		if !a.rootOK(ctx, cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("is-active"), cmdexec.Word("--quiet"), u)) {
			return fail(ExitNotActive, "Protected service is not active after readiness validation: %s", u)
		}
	}
	return nil
}

// @ requires ctx != nil && acc(v.ro(), _) && acc(v.postMem(), _) && swapped != nil
// @ requires forall i int :: { &v2[i] } 0 <= i && i < len(v2) ==> acc(&v2[i], _)
// @ preserves swapped.Token()
func (v *activation) startServices(ctx context.Context, swapped *txn.Swapped, v2 []syspath.Unit) error {
	// @ unfold acc(v.ro(), _)
	// @ unfold acc(v.postMem(), _)
	a := v.a
	if v.post != nil {
		if err := v.post.linkUnlockedEnvironment(ctx, a, swapped /*@, v.mode @*/); err != nil {
			return err
		}
	}
	if !a.systemctl(ctx, unitArgs("reset-failed", nil, unitPostgres, unitPostgresSetup, unitAuthentikMig, unitAuthentikWorker, unitAuthentik, unitCaddy)...) {
		return fail(ExitFailure, "systemctl reset-failed failed.")
	}
	switch v.mode.(type) {
	case SetupMode:
		if err := a.startSetupUnits(ctx); err != nil {
			return err
		}
	case RuntimeMode:
		if err := a.startRuntimeUnits(ctx, v2); err != nil {
			return err
		}
	}
	if err := a.verifyIdentityUnits(ctx); err != nil {
		return err
	}
	if _, ok := v.mode.(RuntimeMode); ok {
		// Restarting Authentik stops its required outpost; the boot target
		// does not pull it back in during runtime activation.
		if !a.systemctl(ctx, unitArgs("start", nil, unitOutpost)...) {
			return fail(ExitServiceStart, "Authentik proxy outpost failed to restart after activation.")
		}
	}
	return nil
}

// ReadinessWindow bounds the Authentik API readiness probe.
var ReadinessWindow = 90 * time.Second

// @ trusted
// @ requires acc(a.Inv(), _)
// @ decreases _
func (a *App) waitReady(ctx context.Context) (err error) {
	deadline := time.Now().Add(ReadinessWindow)
	probeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	client := a.HTTP
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
probe:
	for range 91 {
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, a.S.AuthentikReadyURL.String(), nil)
		if err != nil {
			return fail(ExitNotReady, "Authentik readiness probe could not be built.")
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode < 400 {
				return nil
			}
		}
		select {
		case <-probeCtx.Done():
			break probe
		case <-time.After(time.Second):
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if a.rootOK(ctx, cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("is-failed"), cmdexec.Word("--quiet"), unitAuthentik)) {
		return fail(ExitServiceFailed, "Authentik failed while waiting for API readiness.")
	}
	if time.Now().After(deadline) {
		return fail(ExitNotReady, "Authentik remained active but did not become API-ready within %d seconds.", int(ReadinessWindow.Seconds()))
	}
	return fail(ExitNotReady, "Authentik readiness probe failed after repeated attempts.")
}

// afterCommit needs Committed evidence. Locked boots need only the
// least-privilege outpost token on disk; the superuser API token now
// resolves through the KeePass tree.
//
// @ requires ctx != nil && acc(v.ro(), _) && acc(v.postMem(), _) && acc(done.Mem(), _)
func (v *activation) afterCommit(ctx context.Context, done txn.Committed) error {
	// @ unfold acc(v.ro(), _)
	// @ unfold acc(v.postMem(), _)
	a := v.a
	if v.post == nil {
		return nil
	}
	// @ assert runtimeMode(v.mode)
	// @ unfold acc(a.Inv(), _)
	boot := a.S.BootstrapAuthentikDir
	bootOutpost := boot.Join(syspath.MustName("outpost-token"))
	liveOutpost := done.Root().Join(syspath.MustName("authentik")).Join(syspath.MustName("outpost-token"))
	if v.outpost && a.installOutpost(ctx, liveOutpost, bootOutpost) == nil {
		// @ assert v.outpost
		if err := a.removeFile(ctx, boot.Join(syspath.MustName("api-token"))); err != nil {
			return err
		}
		if err := a.replaceLink(ctx, bootOutpost, a.S.AuthentikRuntimeOutpostTokenFile); err != nil {
			return err
		}
		if err := a.replaceLink(ctx, a.S.AuthentikAPITokenFile, a.S.AuthentikRuntimeAPITokenFile); err != nil {
			return err
		}
	} else {
		a.warn("WARNING: the boot-side Authentik outpost token was not refreshed; browser unlock may be unavailable after reboot.")
	}
	if v.post.retireBootEnvironment {
		// @ assert v.post.retireBootEnvironment
		return a.removeFile(ctx, boot.Join(syspath.MustName("environment")))
	}
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _) && from.IsClean() && to.IsClean()
func (a *App) installOutpost(ctx context.Context, from, to syspath.Abs) error {
	// @ unfold acc(a.Inv(), _)
	if a.Escalates {
		return a.root(ctx, cmdexec.Root(cmdexec.Install, cmdexec.Word("-m"), cmdexec.Mode(0o400),
			cmdexec.Word("-o"), accRoot, cmdexec.Word("-g"), accRoot, from, to))
	}
	src, err := hostfs.OpenRoot(from.Dir())
	if err != nil {
		return err
	}
	defer closeRoot(src)
	dst, err := hostfs.OpenRoot(to.Dir())
	if err != nil {
		return err
	}
	defer closeRoot(dst)
	return secret.InstallPrivateFile(src, from.Base(), dst, to.Base(), 0, 0, true)
}
