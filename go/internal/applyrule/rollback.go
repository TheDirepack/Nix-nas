package applyrule

// RollsBack decides whether a unit that did not start ends the apply. The first
// apply after a boot has nothing to return to, so it records the failure and
// starts the other units. A cancelled apply always ends.
//
// @ ensures res == (failed && (applied || cancelled))
// @ decreases
func RollsBack(failed, applied, cancelled bool) (res bool) {
	return failed && (applied || cancelled)
}

// Step is what the rollback does to one unit.
type Step int

const (
	StepNone Step = iota
	StepStart
	StepStop
	// StepUnverified reports a unit whose state is unknown or changes.
	StepUnverified
	// StepUnsafe reports a unit that would start from the files of the failed apply.
	StepUnsafe
)

/*@
// runs holds for a unit that runs, or that this apply started and that still starts.
ghost
decreases
pure func runs(prior, now string, activated bool) bool {
	return RunningSpec(now) || (!RunningSpec(prior) && activated && now == "activating")
}
@*/

// RestoreUnit decides how a unit gets back to the state that it had before the
// apply. A unit starts only when its previous files are linked again.
//
// @ ensures res == StepStart ==> RunningSpec(prior) && !runs(prior, now, activated) && linked
// @ ensures res == StepStop ==> !RunningSpec(prior) && runs(prior, now, activated)
// @ ensures res == StepNone ==> RunningSpec(prior) == runs(prior, now, activated)
// @ ensures res == StepUnsafe ==> RunningSpec(prior) && !linked
// @ ensures now == "" ==> res == StepUnverified
// @ ensures StableSpec(now) && linked ==> res == StepStart || res == StepStop || res == StepNone
// @ decreases
func RestoreUnit(prior, now string, activated, linked bool) (res Step) {
	ran := Running(prior)
	starting := !ran && activated && now == "activating"
	if !Stable(now) && !starting {
		return StepUnverified
	}
	if ran == (Running(now) || starting) {
		return StepNone
	}
	if !ran {
		return StepStop
	}
	if !linked {
		return StepUnsafe
	}
	return StepStart
}
