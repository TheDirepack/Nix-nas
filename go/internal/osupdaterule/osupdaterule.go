// Package osupdaterule decides the order of the steps of a system update and
// what the start after an interrupted one may do. internal/osupdate gathers the
// facts and acts on the answers.
package osupdaterule

// Step is a phase of an update, or how it ended.
type Step int

const (
	// Validate builds the candidate and checks it without changing the NAS.
	Validate Step = 0
	// Capture records what a rollback needs.
	Capture Step = 1
	// Apply runs the candidate until the next start of the NAS.
	Apply Step = 2
	// Verify checks the running candidate.
	Verify Step = 3
	// Persist makes the candidate the system of the next start.
	Persist Step = 4
	// Confirm checks the persistent candidate.
	Confirm Step = 5
	// Rollback returns to the previous system.
	Rollback Step = 6
	// Finished: the candidate runs, is persistent and passed every check.
	Finished Step = 7
	// Stopped: the previous system runs as before the update.
	Stopped Step = 8
	// Recovery: an administrator must decide.
	Recovery Step = 9
)

// Place says which system a link names.
type Place int

const (
	Elsewhere Place = 0
	Previous  Place = 1
	Candidate Place = 2
)

// Leftover is what an update that did not end left behind.
type Leftover int

const (
	// Manual: the state is mixed or unknown.
	Manual Leftover = 0
	// Untouched: the candidate was never activated.
	Untouched Leftover = 1
	// Completed: every check had passed.
	Completed Leftover = 2
	// Returned: the rollback had finished.
	Returned Leftover = 3
	// Reverted: the previous system runs and is persistent, but no rollback ran.
	Reverted Leftover = 4
	// Unconfirmed: the candidate runs and is persistent, but not every check passed.
	Unconfirmed Leftover = 5
)

/*@
// ActivatedSpec holds for the steps in which the candidate may be in effect.
ghost
decreases
pure func ActivatedSpec(step Step) bool { return Apply <= step && step <= Confirm }
@*/

// Next returns the step after step, which ended well when ok is true. Only a
// candidate that passed Verify becomes persistent, only one that passed Confirm
// finishes the update, and a failure after activation always rolls back.
//
// @ ensures (res == Apply) == (step == Capture && ok)
// @ ensures (res == Persist) == (step == Verify && ok)
// @ ensures (res == Finished) == (step == Confirm && ok)
// @ ensures (res == Rollback) == (ActivatedSpec(step) && !ok)
// @ ensures (res == Stopped) == ((Validate <= step && step < Apply && !ok) || (step == Rollback && ok))
// @ ensures step == Rollback && !ok ==> res == Recovery
// @ ensures res != Recovery && Validate <= step && step < Rollback && ok ==> res == step+1 || res == Finished
// @ decreases
func Next(step Step, ok bool) (res Step) {
	switch step {
	case Validate, Capture:
		if !ok {
			return Stopped
		}
		return step + 1
	case Apply, Verify, Persist, Confirm:
		if !ok {
			return Rollback
		}
		if step == Confirm {
			return Finished
		}
		return step + 1
	case Rollback:
		if ok {
			return Stopped
		}
	case Finished, Stopped, Recovery:
	}
	return Recovery
}

// Locate names the system at path. An empty path is a link that leads nowhere.
//
// @ ensures (res == Candidate) == (path != "" && path == candidate)
// @ ensures res == Previous ==> path != "" && (path == previous || path == profile)
// @ decreases
func Locate(path, candidate, previous, profile string) (res Place) {
	switch {
	case path == "":
		return Elsewhere
	case path == candidate:
		return Candidate
	case path == previous || path == profile:
		return Previous
	}
	return Elsewhere
}

// Assess judges an update that did not end. step is the last step that it
// started, done that this step finished, and running and persistent the systems
// that run now and at the next start.
//
// @ ensures (res == Untouched) == (step == Validate || step == Capture)
// @ ensures (res == Completed) == (step == Confirm && done)
// @ ensures (res == Returned) == (step == Rollback && done)
// @ ensures res == Reverted ==> ActivatedSpec(step) && running == Previous && persistent == Previous
// @ ensures res == Unconfirmed ==> ActivatedSpec(step) && running == Candidate && persistent == Candidate
// @ ensures step == Rollback && !done ==> res == Manual
// @ ensures ActivatedSpec(step) && running != persistent && !(step == Confirm && done) ==> res == Manual
// @ decreases
func Assess(step Step, done bool, running, persistent Place) (res Leftover) {
	switch step {
	case Validate, Capture:
		return Untouched
	case Rollback:
		if done {
			return Returned
		}
	case Apply, Verify, Persist, Confirm:
		switch {
		case step == Confirm && done:
			return Completed
		case running == Previous && persistent == Previous:
			return Reverted
		case running == Candidate && persistent == Candidate:
			return Unconfirmed
		}
	case Finished, Stopped, Recovery:
	}
	return Manual
}

// Admits reports whether a new update may start. A mixed state has no system
// that a rollback could safely return to.
//
// @ ensures res == (left != Manual)
// @ decreases
func Admits(left Leftover) (res bool) { return left != Manual }

// Pending reports whether an administrator should hear about the leftover.
//
// @ ensures res == (left == Manual || left == Reverted || left == Unconfirmed)
// @ decreases
func Pending(left Leftover) (res bool) {
	return left == Manual || left == Reverted || left == Unconfirmed
}
