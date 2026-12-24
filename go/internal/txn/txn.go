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

	// @ requires acc(Mem(), _) && ctx != nil && p.IsClean()
	IsDir(ctx context.Context, p syspath.Abs) bool
	// @ requires acc(Mem(), _) && ctx != nil && p.IsClean()
	IsFile(ctx context.Context, p syspath.Abs) bool
	// @ requires acc(Mem(), _) && ctx != nil && p.IsClean()
	IsSymlink(ctx context.Context, p syspath.Abs) bool
	// @ requires acc(Mem(), _) && ctx != nil && p.IsClean()
	Exists(ctx context.Context, p syspath.Abs) bool
	// @ requires acc(Mem(), _) && ctx != nil && p.IsClean()
	Realpath(ctx context.Context, p syspath.Abs) (string, error)
	// Move must refuse an existing destination.
	//
	// @ requires acc(Mem(), _) && ctx != nil && src.IsClean() && dst.IsClean()
	Move(ctx context.Context, src, dst syspath.Abs) error
	// @ requires acc(Mem(), _) && ctx != nil && p.IsClean()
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

// @ ghost
// @ decreases
// @ pure func (p Plan) clean() bool {
// @ 	return p.root.IsClean() && p.stage.IsClean() && p.previous.IsClean()
// @ }

// @ pred (p Plan) Inv() {
// @ 	p.clean() &&
// @ 	(p.dir != nil ==> acc(p.dir, _) && p.dir.IsClean())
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
// @ requires dir != nil ==> acc(dir, _) && dir.IsClean()
// @ requires root.ZeroOrClean() && stage.ZeroOrClean() && previous.ZeroOrClean()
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
	// @ invariant forall j int :: { paths[j] } 0 <= j && j < i0 ==> paths[j].IsClean() && !paths[j].IsRoot()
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
	// @ assert paths[0].IsClean() && paths[1].IsClean() && paths[2].IsClean()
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
// @ 	c.fs != nil && c.sd != nil && acc(c.fs.Mem(), _) && acc(c.sd.Mem(), _) &&
// @ 	c.plan.clean() &&
// @ 	(c.plan.dir != nil ==> acc(c.plan.dir, _) && c.plan.dir.IsClean())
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

// @ requires acc(&c.log, _)
// @ ensures res != nil && res.ErrorMem()
func (c *core) report(problem string) (res error) {
	return report(c.log, problem)
}

// @ ensures res != nil && res.ErrorMem()
func report(log io.Writer, problem string) (res error) {
	msg := "nas-secret-transaction: " + problem
	if log != nil {
		_, _ = fmt.Fprintln(log, msg)
	}
	return errors.New(msg)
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
// @ requires ctx != nil && fs != nil && sd != nil && acc(fs.Mem(), _) && acc(sd.Mem(), _) && p.Inv()
// @ ensures err == nil ==> res != nil && res.Token() && res.Phase() == PhaseInitialized
// @ ensures err != nil ==> res == nil
func Begin(ctx context.Context, fs FS, sd Systemd, log io.Writer, p Plan) (res *Staged, err error) {
	// @ unfold p.Inv()
	c := &core{fs: fs, sd: sd, log: log, plan: p, phase: PhaseInitialized}
	parents := []syspath.Abs{p.root, p.stage, p.previous}
	// @ invariant acc(&c.log, _) && acc(&c.plan, _) && c.plan == p && acc(fs.Mem(), _)
	// @ invariant forall j int :: { &parents[j] } 0 <= j && j < len(parents) ==> acc(&parents[j], _) && parents[j].IsClean()
	for _, v := range parents {
		physical, err := fs.Realpath(ctx, v.Dir())
		if err != nil || physical != v.Dir().String() {
			return nil, c.report("parent path is missing or traverses a symlink: " + v.String())
		}
	}
	if p.dir != nil {
		d := *p.dir
		if !fs.IsDir(ctx, d) || fs.IsSymlink(ctx, d) {
			return nil, c.report("transaction directory must be a real directory: " + d.String())
		}
		physical, err := fs.Realpath(ctx, d)
		if err != nil {
			return nil, c.report("transaction directory cannot be resolved safely: " + d.String())
		}
		if physical != d.String() {
			return nil, c.report("transaction directory traverses a symlink: " + d.String())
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

// @ requires ctx != nil && sd != nil && acc(sd.Mem(), _)
// @ ensures acc(sd.Mem(), _)
// @ ensures err == nil ==> (res == TargetActive || res == TargetInactive || res == TargetFailed)
func observeTarget(ctx context.Context, sd Systemd, t syspath.Target, log io.Writer) (res TargetState, err error) {
	out, err := sd.Show(ctx, t)
	if err != nil {
		return 0, report(log, "protected target status is unavailable")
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
	return 0, report(log, fmt.Sprintf("protected target has no stable loaded state (load=%s, active=%s, job=%s)", load, active, job))
}

// StopProtectedTarget stops the protected target and every ConsistsOf member
// with an irreversible stop job, then waits for each unit to reach an exact
// stopped state (inactive or failed). It returns the members that were
// stopped. This is the shared implementation used by the secret transaction
// and by nas-secrets stop.
//
// @ requires ctx != nil && sd != nil && acc(sd.Mem(), _)
// @ ensures acc(sd.Mem(), _)
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func StopProtectedTarget(ctx context.Context, sd Systemd, t syspath.Target, log io.Writer) (res []syspath.Member, err error) {
	stopErr := sd.Stop(ctx, t)
	// Neither stop success nor a failed status query proves consumers stopped.
	state, err := observeTarget(ctx, sd, t, log)
	if err != nil {
		return nil, err
	}
	if state != TargetInactive && state != TargetFailed {
		return nil, report(log, fmt.Sprintf("protected target remains active after stop (status %v)", stopErr))
	}
	if stopErr != nil {
		_ = report(log, fmt.Sprintf("protected target reported a stop error but reached a stopped state: %v", stopErr))
	}
	members, err := sd.Members(ctx, t)
	if err != nil {
		return nil, report(log, fmt.Sprintf("unable to list members of %s: %v", t, err))
	}
	stopFailed := false
	// @ invariant 0 <= i && i <= len(members)
	// @ invariant acc(sd.Mem(), _)
	// @ invariant forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
	// @ decreases len(members) - i
	for i := 0; i < len(members); i++ {
		if err := sd.StopUnit(ctx, members[i]); err != nil {
			_ = report(log, fmt.Sprintf("stopping protected member %s failed: %v", members[i], err))
			stopFailed = true
		}
	}
	stopped := true
	// @ invariant 0 <= i && i <= len(members)
	// @ invariant acc(sd.Mem(), _)
	// @ invariant forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
	// @ decreases len(members) - i
	for i := 0; i < len(members); i++ {
		state, err := sd.MemberActiveState(ctx, members[i])
		if err != nil {
			_ = report(log, fmt.Sprintf("unable to read state of protected member %s: %v", members[i], err))
			stopped = false
			continue
		}
		if state != "inactive" && state != "failed" {
			_ = report(log, fmt.Sprintf("protected member %s is %s, not stopped", members[i], state))
			stopped = false
		}
	}
	if !stopped {
		if stopFailed {
			_ = report(log, "stopping protected members exited with an error")
		}
		return nil, report(log, "protected members did not reach a stopped state")
	}
	return members, nil
}

// @ pred (c *core) stopConfirmed() { true }

// @ requires ctx != nil && sd != nil && acc(sd.Mem(), _)
// @ requires forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
// @ ensures acc(sd.Mem(), _)
func membersStopped(ctx context.Context, sd Systemd, members []syspath.Member, log io.Writer) error {
	// @ invariant 0 <= i && i <= len(members)
	// @ invariant acc(sd.Mem(), _)
	// @ invariant forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
	// @ decreases len(members) - i
	for i := 0; i < len(members); i++ {
		state, err := sd.MemberActiveState(ctx, members[i])
		if err != nil || (state != "inactive" && state != "failed") {
			return report(log, fmt.Sprintf("protected member %s is not stopped", members[i]))
		}
	}
	return nil
}

// @ requires ctx != nil && acc(&c.sd, _) && acc(&c.plan, _) && acc(&c.log, _) && c.sd != nil && acc(c.sd.Mem(), _)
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
// @ requires ctx != nil && acc(&c.sd, _) && acc(&c.plan, _) && acc(&c.log, _) && c.sd != nil && acc(c.sd.Mem(), _)
// @ requires forall i int :: { &members[i] } 0 <= i && i < len(members) ==> acc(&members[i])
// @ ensures acc(&c.sd, _) && acc(&c.log, _) && acc(&c.plan, _) && acc(c.sd.Mem(), _)
func (c *core) stillStopped(ctx context.Context, members []syspath.Member) error {
	state, err := observeTarget(ctx, c.sd, c.plan.target, c.log)
	if err != nil || state == TargetActive {
		return c.report("protected target started before the previous secrets were moved aside")
	}
	return membersStopped(ctx, c.sd, members, c.log)
}

// @ requires ctx != nil && acc(&c.fs, _) && acc(&c.plan, _) && acc(&c.log, _) && c.fs != nil && acc(c.fs.Mem(), _) && c.plan.clean()
func (c *core) validateSwapPreconditions(ctx context.Context) error {
	fs, p := c.fs, c.plan
	switch {
	case !fs.IsDir(ctx, p.stage):
		return c.report("staged tree is unavailable: " + p.stage.String())
	case fs.IsSymlink(ctx, p.stage):
		return c.report("staged tree must not be a symlink: " + p.stage.String())
	case !fs.IsFile(ctx, p.stage.Join(syspath.MustName("ready"))):
		return c.report("staged tree is missing its ready marker")
	case fs.IsSymlink(ctx, p.stage.Join(syspath.MustName("ready"))):
		return c.report("staged ready marker must not be a symlink")
	}
	if fs.Exists(ctx, p.root) {
		if !fs.IsDir(ctx, p.root) {
			return c.report("live secret root is not a directory: " + p.root.String())
		}
		if fs.IsSymlink(ctx, p.root) {
			return c.report("live secret root must not be a symlink: " + p.root.String())
		}
	}
	if fs.Exists(ctx, p.previous) {
		return c.report("previous tree already exists: " + p.previous.String())
	}
	return nil
}

// @ requires ctx != nil && acc(&c.fs, _) && acc(&c.plan, _) && acc(&c.log, _) && c.fs != nil && acc(c.fs.Mem(), _) && c.plan.clean()
func (c *core) validatePostSwap(ctx context.Context) error {
	fs, p := c.fs, c.plan
	ready := p.root.Join(syspath.MustName("ready"))
	if !fs.IsDir(ctx, p.root) || fs.IsSymlink(ctx, p.root) || !fs.IsFile(ctx, ready) || fs.IsSymlink(ctx, ready) {
		return c.report("installed secret tree failed post-swap validation")
	}
	return nil
}

// @ decreases
func priorFromState(state TargetState) priorActivity {
	if state == TargetActive {
		return priorActive
	}
	return priorInactive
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
		return nil, c.report(fmt.Sprintf("invalid swap phase: %s", c.phase))
	}
	fs, p := c.fs, c.plan
	if err := c.validateSwapPreconditions(ctx); err != nil {
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, err
	}
	c.swap = true
	c.phase = PhaseObserving
	state, err := observeTarget(ctx, c.sd, c.plan.target, c.log)
	if err != nil {
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, err
	}
	c.prior = priorFromState(state)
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
	if err := c.validatePostSwap(ctx); err != nil {
		// @ fold c.Mem()
		// @ fold s.Token()
		return nil, err
	}
	s.used = true
	// @ fold c.Mem()
	res = &Swapped{c: c}
	// @ fold res.Token()
	return res, nil
}

// @ requires ctx != nil && acc(&c.fs, _) && acc(&c.plan, _) && c.fs != nil && acc(c.fs.Mem(), _) && (c.plan.dir != nil ==> acc(c.plan.dir, _) && c.plan.dir.IsClean())
func (c *core) removeDirectory(ctx context.Context) error {
	if c.plan.dir == nil {
		return nil
	}
	return c.fs.RemoveAll(ctx, *c.plan.dir)
}

// @ requires ctx != nil && acc(&c.fs, _) && acc(&c.plan, _) && acc(&c.log, _) && c.plan.clean()
// @ preserves acc(&c.commit, 1/2)
// @ requires c.fs != nil && acc(c.fs.Mem(), _) && (c.plan.dir != nil ==> acc(c.plan.dir, _) && c.plan.dir.IsClean())
// @ requires !c.commit
func (c *core) rollbackPreSwap(ctx context.Context) bool {
	fs, p := c.fs, c.plan
	// @ assert !c.commit
	// Deleting the transaction directory also deletes the stage; do it
	// only after the stage is gone so a failure keeps every copy.
	if fs.RemoveAll(ctx, p.stage) == nil && c.removeDirectory(ctx) == nil {
		return true
	}
	retained := p.stage.String()
	if p.dir != nil {
		retained = p.dir.String()
	}
	_ = c.report(fmt.Sprintf("pre-swap cleanup was incomplete; retained recovery tree %s; staged tree %s", retained, p.stage))
	return false
}

// @ requires ctx != nil && acc(&c.fs, _) && acc(&c.sd, _) && acc(&c.log, _) && acc(&c.plan, _) && c.plan.clean()
// @ preserves acc(&c.prior, 1/2) && acc(&c.newIn, 1/2) && acc(&c.oldMv, 1/2) && acc(&c.commit, 1/2)
// @ requires c.fs != nil && c.sd != nil && acc(c.fs.Mem(), _) && acc(c.sd.Mem(), _) && (c.plan.dir != nil ==> acc(c.plan.dir, _) && c.plan.dir.IsClean())
// @ requires !c.commit
func (c *core) rollbackPostSwap(ctx context.Context) bool {
	fs, p := c.fs, c.plan
	// An unknown prior state or unconfirmed stop must preserve every tree.
	// The stop is skipped entirely for an unknown prior state.
	if c.prior == priorUnknown {
		return false
	}
	if _, err := c.stopTarget(ctx); err != nil {
		return false
	}
	// @ assert !c.commit && c.prior != priorUnknown && c.stopConfirmed()
	if c.newIn && fs.RemoveAll(ctx, p.root) != nil {
		return false
	}
	if c.oldMv {
		if !fs.IsDir(ctx, p.previous) || fs.IsSymlink(ctx, p.previous) {
			_ = c.report("previous secret tree disappeared or became unsafe during rollback: " + p.previous.String())
			return false
		}
		// @ assert !c.commit && c.prior != priorUnknown && c.stopConfirmed()
		if fs.Move(ctx, p.previous, p.root) != nil {
			return false
		}
	}
	// Starting before the restore is known good would run consumers
	// against a half-rolled-back tree.
	if c.prior == priorActive {
		ready := p.root.Join(syspath.MustName("ready"))
		if !fs.IsFile(ctx, ready) || fs.IsSymlink(ctx, ready) {
			_ = c.report("restored secret tree is not ready; protected target remains stopped")
			return false
		}
		// @ assert !c.commit && c.prior == priorActive && c.stopConfirmed()
		if c.sd.Start(ctx, p.target) != nil {
			return false
		}
	}
	// @ assert !c.commit && c.prior != priorUnknown && c.stopConfirmed()
	if fs.RemoveAll(ctx, p.stage) != nil {
		return false
	}
	if c.removeDirectory(ctx) != nil {
		return false
	}
	return true
}

// @ requires ctx != nil && acc(&c.fs, _) && acc(&c.plan, _) && acc(&c.log, _) && c.plan.clean()
// @ requires c.fs != nil && acc(c.fs.Mem(), _) && (c.plan.dir != nil ==> acc(c.plan.dir, _) && c.plan.dir.IsClean())
func (c *core) logRetainedTrees(ctx context.Context) {
	_ = c.report("rollback was incomplete; inspect systemd and " + c.plan.root.String())
	if c.plan.dir != nil {
		c.logRetained(ctx, *c.plan.dir)
	}
	c.logRetained(ctx, c.plan.stage)
	c.logRetained(ctx, c.plan.previous)
}

// @ requires ctx != nil && acc(&c.fs, _) && acc(&c.log, _) && c.fs != nil && acc(c.fs.Mem(), _) && tree.IsClean()
func (c *core) logRetained(ctx context.Context, tree syspath.Abs) {
	if c.fs.Exists(ctx, tree) || c.fs.IsSymlink(ctx, tree) {
		_ = c.report("retained recovery tree " + tree.String())
	}
}

// @ requires ctx != nil && c.Mem()
// @ ensures c.Mem() && c.committed() == old(c.committed())
// @ ensures old(c.committed()) ==> !res
func (c *core) rollback(ctx context.Context) (res bool) {
	// @ unfold c.Mem()
	if c.commit {
		_ = c.report("refusing rollback after commit")
		// @ fold c.Mem()
		return false
	}
	if !c.swap {
		if !c.rollbackPreSwap(ctx) {
			c.phase = PhaseRollbackIncomplete
			// @ fold c.Mem()
			return false
		}
		c.phase = PhaseRolledBack
		// @ fold c.Mem()
		return true
	}
	if !c.rollbackPostSwap(ctx) {
		c.phase = PhaseRollbackIncomplete
		c.logRetainedTrees(ctx)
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
		_ = c.report(fmt.Sprintf("manual recovery required; primary status %d", primary))
		// @ fold c.Mem()
		return RolledBack{Status: ExitManualRecovery}
	}
	if primary == 0 {
		// @ unfold c.Mem()
		_ = c.report("transaction exited successfully without commit; rolled back")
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
	// The name previous marks a tree kept for recovery. This one is not, also
	// when its removal is interrupted.
	retired := c.plan.previous
	if c.oldMv {
		retired = c.plan.previous.Dir().Join(syspath.MustName("retired"))
		if c.fs.Move(ctx, c.plan.previous, retired) != nil {
			c.phase = PhaseCommitCleanupFailed
			// @ fold c.Mem()
			// @ fold Committed{c: c}.Mem()
			return Committed{c: c}, &CommitCleanupError{msg: c.report("committed new tree but could not retire previous tree").Error()}
		}
	}
	if c.fs.RemoveAll(ctx, retired) != nil {
		c.phase = PhaseCommitCleanupFailed
		// @ fold c.Mem()
		// @ fold Committed{c: c}.Mem()
		return Committed{c: c}, &CommitCleanupError{msg: c.report("committed new tree but could not remove previous tree").Error()}
	}
	if c.removeDirectory(ctx) != nil {
		c.phase = PhaseCommitCleanupFailed
		// @ fold c.Mem()
		// @ fold Committed{c: c}.Mem()
		return Committed{c: c}, &CommitCleanupError{msg: c.report("committed new tree but could not remove transaction directory").Error()}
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
// @ ensures res.IsClean()
// @ pure
// @ decreases
func (k Committed) Root() (res syspath.Abs) {
	return /*@ unfolding acc(k.Mem(), _) in unfolding acc(k.c.Mem(), _) in @*/ k.c.plan.root
}
