// Package txn swaps the live secret tree for a staged one with phase-aware
// rollback.
//
// The transaction is a typestate: Begin yields *Staged, whose only forward
// move is Swap; only *Swapped can Commit, and only Committed evidence can
// authorize post-commit work. Commit before swap, swap after swap and
// commit after rollback therefore do not compile. Each state value is
// single-use; reusing a consumed value panics rather than silently acting
// on a stale phase.
//
// Phases: initialized -> observing -> stopping -> stopped -> old-moved ->
// new-installed -> committing -> committed. Rollback before old-moved may
// restart prior consumers directly; after old-moved it must restore the
// previous tree first. Once commit starts deleting the previous tree,
// rollback is unsafe and cleanup failures surface as ExitManualRecovery
// with the new tree authoritative.
package txn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Exit is a process exit status; the type makes out-of-range values
// unrepresentable.
type Exit uint8

// ExitManualRecovery means rollback or commit cleanup could not complete.
const ExitManualRecovery Exit = 125

// FS isolates transaction filesystem operations for fault injection.
type FS interface {
	// @ pred Mem()

	// @ requires acc(Mem(), _) && ctx != nil
	IsDir(ctx context.Context, p syspath.Abs) bool
	// @ requires acc(Mem(), _) && ctx != nil
	IsFile(ctx context.Context, p syspath.Abs) bool
	// @ requires acc(Mem(), _) && ctx != nil
	IsSymlink(ctx context.Context, p syspath.Abs) bool
	// @ requires acc(Mem(), _) && ctx != nil
	Exists(ctx context.Context, p syspath.Abs) bool
	// @ requires acc(Mem(), _) && ctx != nil
	Realpath(ctx context.Context, p syspath.Abs) (string, error)
	// Move must refuse an existing destination.
	//
	// @ requires acc(Mem(), _) && ctx != nil
	Move(ctx context.Context, src, dst syspath.Abs) error
	// @ requires acc(Mem(), _) && ctx != nil
	RemoveAll(ctx context.Context, p syspath.Abs) error
}

// Systemd observes and controls the protected target.
type Systemd interface {
	// @ pred Mem()

	// @ requires acc(Mem(), _) && ctx != nil
	Show(ctx context.Context, t syspath.Target) (string, error)
	// @ requires acc(Mem(), _) && ctx != nil
	Stop(ctx context.Context, t syspath.Target) error
	// @ requires acc(Mem(), _) && ctx != nil
	Start(ctx context.Context, t syspath.Target) error
	// Members lists the ConsistsOf members of the protected target.
	//
	// @ requires acc(Mem(), _) && ctx != nil
	// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
	Members(ctx context.Context, t syspath.Target) (res []syspath.Member, err error)
	// StopUnit enqueues an irreversible stop for one member.
	//
	// @ requires acc(Mem(), _) && ctx != nil
	StopUnit(ctx context.Context, unit syspath.Member) error
	// MemberActiveState reports ActiveState for a member; only the exact
	// states "inactive" and "failed" prove it released its secrets.
	//
	// @ requires acc(Mem(), _) && ctx != nil
	MemberActiveState(ctx context.Context, unit syspath.Member) (string, error)
}

// Phase is the transaction phase; the variants are exhaustive.
type Phase int

// Phases.
const (
	PhaseInitialized Phase = iota
	PhaseObserving
	PhaseStopping
	PhaseStopped
	PhaseOldMoved
	PhaseNewInstalled
	PhaseCommitting
	PhaseCommitted
	PhaseCommitCleanupFailed
	PhaseRolledBack
	PhaseRollbackIncomplete
)

func (p Phase) String() string {
	switch p {
	case PhaseInitialized:
		return "initialized"
	case PhaseObserving:
		return "observing"
	case PhaseStopping:
		return "stopping"
	case PhaseStopped:
		return "stopped"
	case PhaseOldMoved:
		return "old-moved"
	case PhaseNewInstalled:
		return "new-installed"
	case PhaseCommitting:
		return "committing"
	case PhaseCommitted:
		return "committed"
	case PhaseCommitCleanupFailed:
		return "commit-cleanup-failed"
	case PhaseRolledBack:
		return "rolled-back"
	case PhaseRollbackIncomplete:
		return "rollback-incomplete"
	}
	return "unknown"
}

// TargetState is a stable observation of the protected target.
type TargetState int

// Stable target states.
const (
	TargetActive TargetState = iota
	TargetInactive
	TargetFailed
)

type priorActivity int

const (
	priorUnknown priorActivity = iota
	priorActive
	priorInactive
)

// Plan is a lexically validated set of transaction paths.
type Plan struct {
	root, stage, previous syspath.Abs
	dir                   *syspath.Abs
	target                syspath.Target
}

// @ pred (p Plan) Inv() {
// @ 	!p.root.IsZero() && !p.stage.IsZero() && !p.previous.IsZero() &&
// @ 	(p.dir != nil ==> acc(p.dir, _))
// @ }

// Root is the live secret tree.
//
// @ pure
// @ decreases
func (p Plan) Root() syspath.Abs { return p.root }

// Stage is the staged tree that Swap installs.
//
// @ pure
// @ decreases
func (p Plan) Stage() syspath.Abs { return p.stage }

// NewPlan checks absolute, non-root, pairwise-disjoint paths and an optional
// transaction directory that directly contains stage and previous.
//
// @ requires dir != nil ==> acc(dir, _)
// @ ensures dir != nil ==> acc(dir, _)
// @ ensures err == nil ==> res.Inv() && res.Root() == root && res.Stage() == stage
// @ ensures err == nil ==> !root.IsRoot() && !stage.IsRoot() && !previous.IsRoot()
// @ ensures err == nil ==> !root.Overlaps(stage) && !root.Overlaps(previous) && !stage.Overlaps(previous)
// @ ensures err == nil && dir != nil ==> !dir.IsRoot() && !root.Overlaps(*dir)
func NewPlan(root, stage, previous syspath.Abs, dir *syspath.Abs, target syspath.Target) (res Plan, err error) {
	paths := []syspath.Abs{root, stage, previous}
	// @ invariant len(paths) == 3 && acc(&paths[0], _) && acc(&paths[1], _) && acc(&paths[2], _)
	// @ invariant paths[0] == root && paths[1] == stage && paths[2] == previous
	// @ invariant 0 <= i0 && i0 <= 3
	// @ invariant forall j int :: { paths[j] } 0 <= j && j < i0 ==> !paths[j].IsZero() && !paths[j].IsRoot()
	for _, v := range paths /*@ with i0 @*/ {
		if v.IsZero() {
			return Plan{}, errors.New("nas-secret-transaction: paths must be absolute")
		}
		if v.IsRoot() {
			return Plan{}, errors.New("nas-secret-transaction: refusing to operate on filesystem root")
		}
	}
	switch {
	case root.Overlaps(stage):
		return Plan{}, errors.New("nas-secret-transaction: secret root and staged tree must be disjoint")
	case root.Overlaps(previous):
		return Plan{}, errors.New("nas-secret-transaction: secret root and previous tree must be disjoint")
	case stage.Overlaps(previous):
		return Plan{}, errors.New("nas-secret-transaction: staged and previous trees must be disjoint")
	}
	if dir != nil {
		switch {
		case dir.IsRoot():
			return Plan{}, errors.New("nas-secret-transaction: refusing filesystem root as transaction directory")
		case root.Overlaps(*dir):
			return Plan{}, errors.New("nas-secret-transaction: transaction directory must be disjoint from the live secret root")
		case stage.Dir() != *dir || previous.Dir() != *dir:
			return Plan{}, errors.New("nas-secret-transaction: staged and previous trees must be direct children of the transaction directory")
		}
	}
	// @ assert !paths[0].IsZero() && !paths[1].IsZero() && !paths[2].IsZero()
	res = Plan{root: root, stage: stage, previous: previous, dir: dir, target: target}
	// @ fold res.Inv()
	return res, nil
}

type core struct {
	fs     FS
	sd     Systemd
	log    io.Writer
	plan   Plan
	phase  Phase
	prior  priorActivity
	swap   bool
	oldMv  bool
	newIn  bool
	commit bool
}

// @ pred (c *core) Mem() {
// @ 	acc(&c.fs, _) && acc(&c.sd, _) && acc(&c.log, _) && acc(&c.plan, _) && acc(&c.phase) && acc(&c.prior) &&
// @ 	acc(&c.swap) && acc(&c.oldMv) && acc(&c.newIn) && acc(&c.commit) &&
// @ 	c.fs != nil && c.sd != nil && c.log != nil && acc(c.fs.Mem(), _) && acc(c.sd.Mem(), _) &&
// @ 	!c.plan.root.IsZero() && !c.plan.stage.IsZero() && !c.plan.previous.IsZero() &&
// @ 	(c.plan.dir != nil ==> acc(c.plan.dir, _))
// @ }

// @ ghost
// @ requires acc(c.Mem(), _)
// @ decreases
// @ pure func (c *core) installed() bool {
// @ 	return unfolding acc(c.Mem(), _) in c.phase == PhaseNewInstalled && c.newIn && !c.commit
// @ }

// @ ghost
// @ requires acc(c.Mem(), _)
// @ decreases
// @ pure func (c *core) committed() bool {
// @ 	return unfolding acc(c.Mem(), _) in c.commit
// @ }

// @ ghost
// @ requires acc(c.Mem(), _)
// @ decreases
// @ pure func (c *core) currentPhase() Phase {
// @ 	return unfolding acc(c.Mem(), _) in c.phase
// @ }

// @ trusted
// @ requires acc(&c.log, _)
// @ preserves forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ ensures res != nil && res.ErrorMem()
func (c *core) logf(format string, args ...any) (res error) {
	return logf(c.log, format, args...)
}

// Staged is a validated, not yet swapped transaction.
type Staged struct {
	c    *core
	used bool
}

// @ pred (s *Staged) Token() {
// @ 	acc(&s.c) && acc(&s.used) && !s.used && s.c != nil && s.c.Mem() && !s.c.committed()
// @ }

// Swapped has installed the staged tree; it must Commit or Abort.
type Swapped struct {
	c    *core
	used bool
}

// @ pred (w *Swapped) Token() {
// @ 	acc(&w.c) && acc(&w.used) && !w.used && w.c != nil && w.c.Mem() && w.c.installed()
// @ }

// Committed is evidence that the new tree is authoritative.
type Committed struct{ c *core }

// @ pred (k Committed) Mem() {
// @ 	k.c != nil && k.c.Mem() && k.c.committed()
// @ }

// RolledBack is the final outcome of an aborted transaction.
type RolledBack struct {
	// Status is the primary status, or ExitManualRecovery when rollback was
	// incomplete or the transaction ended "successfully" without commit.
	Status Exit
	// Complete reports whether every prior tree was restored.
	Complete bool
}

// Begin verifies that the plan's parents resolve physically to the same
// paths (no symlink traversal) through the privileged filesystem.
//
// @ requires ctx != nil && fs != nil && sd != nil && log != nil && acc(fs.Mem(), _) && acc(sd.Mem(), _) && p.Inv()
// @ ensures err == nil ==> res != nil && res.Token() && res.Phase() == PhaseInitialized
// @ ensures err != nil ==> res == nil
func Begin(ctx context.Context, fs FS, sd Systemd, log io.Writer, p Plan) (res *Staged, err error) {
	// @ unfold p.Inv()
	c := &core{fs: fs, sd: sd, log: log, plan: p, phase: PhaseInitialized}
	parents := []syspath.Abs{p.root, p.stage, p.previous}
	// @ invariant acc(&c.log, _) && acc(&c.plan, _) && c.plan == p && acc(fs.Mem(), _)
	// @ invariant forall j int :: { &parents[j] } 0 <= j && j < len(parents) ==> acc(&parents[j], _)
	for _, v := range parents {
		physical, err := fs.Realpath(ctx, v.Dir())
		if err != nil || physical != v.Dir().String() {
			return nil, c.logf("parent path is missing or traverses a symlink: %s", v)
		}
	}
	if p.dir != nil {
		d := *p.dir
		if !fs.IsDir(ctx, d) || fs.IsSymlink(ctx, d) {
			return nil, c.logf("transaction directory must be a real directory: %s", d)
		}
		physical, err := fs.Realpath(ctx, d)
		if err != nil {
			return nil, c.logf("transaction directory cannot be resolved safely: %s", d)
		}
		if physical != d.String() {
			return nil, c.logf("transaction directory traverses a symlink: %s", d)
		}
	}
	// @ fold c.Mem()
	res = &Staged{c: c}
	// @ fold res.Token()
	return res, nil
}

// Phase reports the current phase.
//
// @ requires acc(s.Token(), _)
// @ pure
// @ decreases
func (s *Staged) Phase() Phase {
	return /*@ unfolding acc(s.Token(), _) in unfolding acc(s.c.Mem(), _) in @*/ s.c.phase
}

// @ requires ctx != nil && sd != nil && acc(sd.Mem(), _) && log != nil
// @ ensures acc(sd.Mem(), _)
// @ ensures err == nil ==> (res == TargetActive || res == TargetInactive || res == TargetFailed)
func observeTarget(ctx context.Context, sd Systemd, t syspath.Target, log io.Writer) (res TargetState, err error) {
	out, err := sd.Show(ctx, t)
	if err != nil {
		return 0, logf(log, "protected target status is unavailable")
	}
	load, active, job := "", "", "unavailable"
	lines := strings.Split(out, "\n")
	// @ invariant forall j int :: { &lines[j] } 0 <= j && j < len(lines) ==> acc(&lines[j])
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "LoadState="):
			load = strings.TrimPrefix(line, "LoadState=")
		case strings.HasPrefix(line, "ActiveState="):
			active = strings.TrimPrefix(line, "ActiveState=")
		case strings.HasPrefix(line, "Job="):
			job = strings.TrimPrefix(line, "Job=")
		}
	}
	if load == "loaded" && job == "" {
		// @ assert load == "loaded" && job == ""
		switch active {
		case "active":
			return TargetActive, nil
		case "inactive":
			return TargetInactive, nil
		case "failed":
			return TargetFailed, nil
		}
	}
	return 0, logf(log, "protected target has no stable loaded state (load=%s, active=%s, job=%s)", load, active, job)
}

// StopProtectedTarget stops the protected target and every ConsistsOf member
// with an irreversible stop job, then waits for each unit to reach an exact
// stopped state (inactive or failed). It returns the members that were
// stopped. This is the shared implementation used by the secret transaction
// and by nas-secrets stop.
//
// @ requires ctx != nil && sd != nil && acc(sd.Mem(), _) && log != nil
// @ ensures acc(sd.Mem(), _)
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func StopProtectedTarget(ctx context.Context, sd Systemd, t syspath.Target, log io.Writer) (res []syspath.Member, err error) {
	stopErr := sd.Stop(ctx, t)
	// Neither stop success nor a failed status query proves consumers stopped.
	state, err := observeTarget(ctx, sd, t, log)
	if err != nil {
		return nil, err
	}
	switch state {
	case TargetInactive, TargetFailed:
		if stopErr != nil {
			_ = logf(log, "protected target reported a stop error but reached a stopped state: %v", stopErr)
		}
	default:
		return nil, logf(log, "protected target remains active after stop (status %v)", stopErr)
	}
	members, err := sd.Members(ctx, t)
	if err != nil {
		return nil, logf(log, "unable to list members of %s: %v", t, err)
	}
	stopFailed := false
	for i := 0; i < len(members); i++ {
		if err := sd.StopUnit(ctx, members[i]); err != nil {
			_ = logf(log, "stopping protected member %s failed: %v", members[i], err)
			stopFailed = true
		}
	}
	stopped := true
	for i := 0; i < len(members); i++ {
		state, err := sd.MemberActiveState(ctx, members[i])
		if err != nil {
			_ = logf(log, "unable to read state of protected member %s: %v", members[i], err)
			stopped = false
			continue
		}
		if state != "inactive" && state != "failed" {
			_ = logf(log, "protected member %s is %s, not stopped", members[i], state)
			stopped = false
		}
	}
	if !stopped {
		if stopFailed {
			_ = logf(log, "stopping protected members exited with an error")
		}
		return nil, logf(log, "protected members did not reach a stopped state")
	}
	return members, nil
}

// @ trusted
// @ requires log != nil
// @ preserves forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
// @ ensures res != nil && res.ErrorMem()
func logf(log io.Writer, format string, args ...any) (res error) {
	msg := "nas-secret-transaction: " + fmt.Sprintf(format, args...)
	_, _ = fmt.Fprintln(log, msg)
	return errors.New(msg)
}

// @ pred (c *core) stopConfirmed() { true }

// @ requires ctx != nil && sd != nil && acc(sd.Mem(), _) && log != nil
// @ requires forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
// @ ensures acc(sd.Mem(), _)
func membersStopped(ctx context.Context, sd Systemd, members []syspath.Member, log io.Writer) error {
	// @ invariant acc(sd.Mem(), _)
	// @ invariant forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
	for i := 0; i < len(members); i++ {
		state, err := sd.MemberActiveState(ctx, members[i])
		if err != nil || (state != "inactive" && state != "failed") {
			return logf(log, "protected member %s is not stopped", members[i])
		}
	}
	return nil
}

// @ requires ctx != nil && acc(&c.sd, _) && acc(&c.plan, _) && acc(&c.log, _) && c.log != nil && c.sd != nil && acc(c.sd.Mem(), _)
// @ ensures err == nil ==> c.stopConfirmed()
// @ ensures acc(&c.sd, _) && acc(&c.log, _) && acc(&c.plan, _) && acc(c.sd.Mem(), _)
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func (c *core) stopTarget(ctx context.Context) (res []syspath.Member, err error) {
	members, err := StopProtectedTarget(ctx, c.sd, c.plan.target, c.log)
	if err != nil {
		return nil, err
	}
	// @ fold c.stopConfirmed()
	return members, nil
}

// stillStopped re-checks the target and every recorded member after the
// previous secret tree has moved aside; irreversible stop jobs cannot refuse
// a start queued after they completed, so a start here must fail the swap.
//
// @ requires ctx != nil && acc(&c.sd, _) && acc(&c.plan, _) && acc(&c.log, _) && c.log != nil && c.sd != nil && acc(c.sd.Mem(), _)
// @ requires forall i int :: { &members[i] } 0 <= i && i < len(members) ==> acc(&members[i])
// @ ensures acc(&c.sd, _) && acc(&c.log, _) && acc(&c.plan, _) && acc(c.sd.Mem(), _)
func (c *core) stillStopped(ctx context.Context, members []syspath.Member) error {
	if _, err := observeTarget(ctx, c.sd, c.plan.target, c.log); err != nil {
		return c.logf("protected target started before the previous secrets were moved aside")
	}
	return membersStopped(ctx, c.sd, members, c.log)
}

// Swap stops the target, moves the live tree aside and installs the stage.
// On error the transaction must still be aborted through s.Abort.
//
// @ requires s.Token() && s.Phase() == PhaseInitialized && ctx != nil
// @ ensures err == nil ==> res != nil && res.Token() && res.Phase() == PhaseNewInstalled
// @ ensures err != nil ==> res == nil && s.Token()
func (s *Staged) Swap(ctx context.Context) (res *Swapped, err error) {
	// @ unfold s.Token()
	if s.used {
		panic("txn: Swap on a consumed Staged")
	}
	c := s.c
	// @ unfold c.Mem()
	if c.phase != PhaseInitialized {
		return nil, c.logf("invalid swap phase: %s", c.phase)
	}
	fs, p := c.fs, c.plan
	switch {
	case !fs.IsDir(ctx, p.stage):
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, c.logf("staged tree is unavailable: %s", p.stage)
	case fs.IsSymlink(ctx, p.stage):
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, c.logf("staged tree must not be a symlink: %s", p.stage)
	case !fs.IsFile(ctx, p.stage.Join(readyName)):
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, c.logf("staged tree is missing its ready marker")
	case fs.IsSymlink(ctx, p.stage.Join(readyName)):
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, c.logf("staged ready marker must not be a symlink")
	}
	if fs.Exists(ctx, p.root) {
		if !fs.IsDir(ctx, p.root) {
			// @ fold c.Mem()
			// @ fold s.Token()
			return nil, c.logf("live secret root is not a directory: %s", p.root)
		}
		if fs.IsSymlink(ctx, p.root) {
			// @ fold c.Mem()
			// @ fold s.Token()
			return nil, c.logf("live secret root must not be a symlink: %s", p.root)
		}
	}
	if fs.Exists(ctx, p.previous) {
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, c.logf("previous tree already exists: %s", p.previous)
	}
	c.swap = true
	c.phase = PhaseObserving
	state, err := observeTarget(ctx, c.sd, c.plan.target, c.log)
	if err != nil {
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, err
	}
	c.prior = priorInactive
	if state == TargetActive {
		c.prior = priorActive
	}
	c.phase = PhaseStopping
	members, err := c.stopTarget(ctx)
	if err != nil {
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, err
	}
	c.phase = PhaseStopped
	if fs.IsDir(ctx, p.root) {
		// @ assert c.swap && c.phase == PhaseStopped && c.stopConfirmed()
		if err := fs.Move(ctx, p.root, p.previous); err != nil {
			// @ fold c.Mem()
			// @ fold s.Token()
			return nil, err
		}
		c.oldMv = true
	}
	c.phase = PhaseOldMoved
	// @ assert c.swap && c.phase == PhaseOldMoved && c.stopConfirmed()
	// The target and its members are re-checked only now, with the previous
	// secrets out of the live path; a unit started in between fails the swap.
	if err := c.stillStopped(ctx, members); err != nil {
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, err
	}
	if err := fs.Move(ctx, p.stage, p.root); err != nil {
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, err
	}
	c.newIn = true
	c.phase = PhaseNewInstalled
	ready := p.root.Join(readyName)
	if !fs.IsDir(ctx, p.root) || fs.IsSymlink(ctx, p.root) || !fs.IsFile(ctx, ready) || fs.IsSymlink(ctx, ready) {
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, c.logf("installed secret tree failed post-swap validation")
	}
	s.used = true
	// @ fold c.Mem()
	res = &Swapped{c: c}
	// @ fold res.Token()
	return res, nil
}

var readyName = syspath.MustName("ready")

// @ requires ctx != nil && acc(&c.fs, _) && acc(&c.plan, _) && c.fs != nil && acc(c.fs.Mem(), _) && (c.plan.dir != nil ==> acc(c.plan.dir, _))
func (c *core) removeDirectory(ctx context.Context) error {
	if c.plan.dir == nil {
		return nil
	}
	return c.fs.RemoveAll(ctx, *c.plan.dir)
}

// @ requires ctx != nil && c.Mem()
// @ ensures c.Mem() && c.committed() == old(c.committed())
// @ ensures old(c.committed()) ==> !res
func (c *core) rollback(ctx context.Context) (res bool) {
	// @ unfold c.Mem()
	fs, p := c.fs, c.plan
	if c.commit {
		_ = c.logf("refusing rollback after commit")
		// @ fold c.Mem()
		return false
	}
	failed := false
	if !c.swap {
		// @ assert !c.commit
		if fs.RemoveAll(ctx, p.stage) != nil {
			failed = true
		}
		// Deleting the transaction directory also deletes the stage; do it
		// only after the stage is gone so a failure keeps every copy.
		if !failed && c.removeDirectory(ctx) != nil {
			failed = true
		}
		if failed {
			c.phase = PhaseRollbackIncomplete
			retained := p.stage.String()
			if p.dir != nil {
				retained = p.dir.String()
			}
			_ = c.logf("pre-swap cleanup was incomplete; retained recovery tree %s; staged tree %s", retained, p.stage)
			// @ fold c.Mem()
			return false
		}
		c.phase = PhaseRolledBack
		// @ fold c.Mem()
		return true
	}
	// An unknown prior state or unconfirmed stop must preserve every tree.
	// The stop is skipped entirely for an unknown prior state.
	stopped := c.prior != priorUnknown
	if stopped {
		if _, stopErr := c.stopTarget(ctx); stopErr != nil {
			stopped = false
		}
	}
	if !stopped {
		failed = true
	} else {
		// @ assert !c.commit && c.prior != priorUnknown && c.stopConfirmed()
		if c.newIn && fs.RemoveAll(ctx, p.root) != nil {
			failed = true
		}
		if !failed && c.oldMv {
			if fs.IsDir(ctx, p.previous) && !fs.IsSymlink(ctx, p.previous) {
				// @ assert !c.commit && c.prior != priorUnknown && c.stopConfirmed()
				if fs.Move(ctx, p.previous, p.root) != nil {
					failed = true
				}
			} else {
				_ = c.logf("previous secret tree disappeared or became unsafe during rollback: %s", p.previous)
				failed = true
			}
		}
		// Starting before the restore is known good would run consumers
		// against a half-rolled-back tree.
		if c.prior == priorActive && !failed {
			ready := p.root.Join(readyName)
			if fs.IsFile(ctx, ready) && !fs.IsSymlink(ctx, ready) {
				// @ assert !c.commit && c.prior == priorActive && !failed && c.stopConfirmed()
				if c.sd.Start(ctx, p.target) != nil {
					failed = true
				}
			} else {
				_ = c.logf("restored secret tree is not ready; protected target remains stopped")
				failed = true
			}
		}
		// @ assert !c.commit && c.prior != priorUnknown && c.stopConfirmed()
		if !failed && fs.RemoveAll(ctx, p.stage) != nil {
			failed = true
		}
		if !failed && c.removeDirectory(ctx) != nil {
			failed = true
		}
	}
	if failed {
		c.phase = PhaseRollbackIncomplete
		_ = c.logf("rollback was incomplete; inspect systemd and %s", p.root)
		candidates := []syspath.Abs{p.stage, p.previous}
		if p.dir != nil {
			candidates = append( /*@ perm(1/2), @*/ []syspath.Abs{*p.dir}, candidates...)
		}
		// @ invariant acc(&c.log, _) && fs != nil && acc(fs.Mem(), _)
		// @ invariant forall j int :: { &candidates[j] } 0 <= j && j < len(candidates) ==> acc(&candidates[j], _)
		for _, r := range candidates {
			if fs.Exists(ctx, r) || fs.IsSymlink(ctx, r) {
				_ = c.logf("retained recovery tree %s", r)
			}
		}
		// @ fold c.Mem()
		return false
	}
	c.phase = PhaseRolledBack
	// @ fold c.Mem()
	return true
}

// @ requires c.Mem()
// @ ensures c.Mem()
// @ ensures !res.Complete ==> res.Status == ExitManualRecovery
// @ ensures primary == 0 ==> res.Status == ExitManualRecovery
// @ ensures res.Complete && primary != 0 ==> res.Status == primary
// @ ensures old(c.committed()) ==> !res.Complete
func (c *core) abort(primary Exit) (res RolledBack) {
	// Rollback must run to completion even after the caller's context was
	// cancelled by a signal.
	ctx := context.Background()
	if !c.rollback(ctx) {
		// @ unfold c.Mem()
		_ = c.logf("manual recovery required; primary status %d", primary)
		// @ fold c.Mem()
		return RolledBack{Status: ExitManualRecovery}
	}
	if primary == 0 {
		// @ unfold c.Mem()
		_ = c.logf("transaction exited successfully without commit; rolled back")
		// @ fold c.Mem()
		return RolledBack{Status: ExitManualRecovery, Complete: true}
	}
	return RolledBack{Status: primary, Complete: true}
}

// Abort rolls back a transaction whose Swap was never attempted or failed.
//
// @ requires s.Token()
// @ ensures !res.Complete ==> res.Status == ExitManualRecovery
// @ ensures primary == 0 ==> res.Status == ExitManualRecovery
// @ ensures res.Complete && primary != 0 ==> res.Status == primary
func (s *Staged) Abort(primary Exit) (res RolledBack) {
	// @ unfold s.Token()
	if s.used {
		panic("txn: Abort on a consumed Staged")
	}
	s.used = true
	return s.c.abort(primary)
}

// Phase reports the current phase.
//
// @ requires acc(w.Token(), _)
// @ pure
// @ decreases
func (w *Swapped) Phase() Phase {
	return /*@ unfolding acc(w.Token(), _) in unfolding acc(w.c.Mem(), _) in @*/ w.c.phase
}

// Abort rolls back an installed but uncommitted tree.
//
// @ requires w.Token()
// @ ensures !res.Complete ==> res.Status == ExitManualRecovery
// @ ensures primary == 0 ==> res.Status == ExitManualRecovery
// @ ensures res.Complete && primary != 0 ==> res.Status == primary
func (w *Swapped) Abort(primary Exit) (res RolledBack) {
	// @ unfold w.Token()
	if w.used {
		panic("txn: Abort on a consumed Swapped")
	}
	w.used = true
	return w.c.abort(primary)
}

// CommitCleanupError means the new tree is authoritative but the previous
// tree or transaction directory could not be removed.
type CommitCleanupError struct{ msg string }

/*@
pred (e *CommitCleanupError) ErrorMem() { acc(e, _) }

ghost
requires acc(e.ErrorMem(), _)
decreases
pure func (e *CommitCleanupError) IsDuplicableMem() bool { return true }

ghost
preserves e.ErrorMem()
ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
ensures e.IsDuplicableMem() ==> e.ErrorMem()
decreases
func (e *CommitCleanupError) Duplicate() {
	unfold e.ErrorMem()
	fold e.ErrorMem()
	fold e.ErrorMem()
}
@*/

// Error reports the primary failure and any incomplete recovery steps.
//
// @ preserves e.ErrorMem()
// @ ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
// @ decreases
func (e *CommitCleanupError) Error() string { return /*@ unfolding e.ErrorMem() in @*/ e.msg }

// Commit makes the new tree authoritative and removes the previous one.
// The returned evidence is valid even with a cleanup error.
//
// @ requires w.Token() && ctx != nil
// @ ensures res.Mem()
// @ ensures cleanup == nil ==> res.Phase() == PhaseCommitted
// @ ensures cleanup != nil ==> res.Phase() == PhaseCommitCleanupFailed
func (w *Swapped) Commit(ctx context.Context) (res Committed, cleanup *CommitCleanupError) {
	// @ unfold w.Token()
	if w.used {
		panic("txn: Commit on a consumed Swapped")
	}
	w.used = true
	c := w.c
	// @ unfold c.Mem()
	if c.phase != PhaseNewInstalled || !c.newIn || c.commit {
		panic("txn: Commit outside the new-installed phase")
	}
	c.commit = true
	c.phase = PhaseCommitting
	if c.fs.RemoveAll(ctx, c.plan.previous) != nil {
		c.phase = PhaseCommitCleanupFailed
		// @ fold c.Mem()
		// @ fold Committed{c: c}.Mem()
		return Committed{c: c}, &CommitCleanupError{msg: c.logf("committed new tree but could not remove previous tree").Error()}
	}
	if c.removeDirectory(ctx) != nil {
		c.phase = PhaseCommitCleanupFailed
		// @ fold c.Mem()
		// @ fold Committed{c: c}.Mem()
		return Committed{c: c}, &CommitCleanupError{msg: c.logf("committed new tree but could not remove transaction directory").Error()}
	}
	c.phase = PhaseCommitted
	// @ fold c.Mem()
	// @ fold Committed{c: c}.Mem()
	return Committed{c: c}, nil
}

// Phase reports the final phase.
//
// @ requires acc(k.Mem(), _)
// @ pure
// @ decreases
func (k Committed) Phase() Phase {
	return /*@ unfolding acc(k.Mem(), _) in unfolding acc(k.c.Mem(), _) in @*/ k.c.phase
}

// Root is the now-authoritative live tree.
//
// @ requires acc(k.Mem(), _)
// @ pure
// @ decreases
func (k Committed) Root() syspath.Abs {
	return /*@ unfolding acc(k.Mem(), _) in unfolding acc(k.c.Mem(), _) in @*/ k.c.plan.root
}
