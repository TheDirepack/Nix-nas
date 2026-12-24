// +gobra

package healthrule

// Phase is the activity that systemd reports for a unit.
type Phase int

const (
	Unobserved Phase = iota
	Active
	Inactive
	Crashed
	Starting
	Stopping
)

// Unit is what systemd reports about one unit, and what it is for.
type Unit struct {
	Phase Phase
	// Restarting means that the unit failed and waits for the next attempt.
	Restarting bool
	// Exhausted means that systemd gave up after too many attempts.
	Exhausted bool
	// Skipped and Refused are the outcome of the last start: a condition or an
	// assertion was not met. systemd counts a skipped start as a success.
	Skipped, Refused bool
	// Ran means that the last run succeeded.
	Ran bool
	// Expected means that the unit must be active now. On-demand owners and
	// scheduled jobs are not expected.
	Expected bool
	// Finite means that a unit does its work and ends.
	Finite bool
}

// Verdict says why a unit is not in the state it must have.
type Verdict int

const (
	NotObserved Verdict = iota
	Fine
	IsStarting
	IsStopping
	IsStopped
	WasSkipped
	WasRefused
	IsBroken
	IsRestarting
	IsExhausted
)

// Broken says that the unit was seen to fail.
//
// @ ensures res == (v == IsBroken || v == IsRestarting || v == IsExhausted)
// @ decreases
// @ pure
func Broken(v Verdict) (res bool) {
	return v == IsBroken || v == IsRestarting || v == IsExhausted
}

// Judge never accepts an expected unit that systemd skipped, refused or did not
// report.
//
// @ ensures u.Phase == Unobserved && !u.Restarting ==> res == NotObserved
// @ ensures Broken(res) == (u.Phase == Crashed || u.Restarting)
// @ ensures u.Phase == Crashed && u.Exhausted && !u.Restarting ==> res == IsExhausted
// @ ensures res == Fine && u.Expected ==> u.Phase == Active || (u.Phase == Inactive && u.Finite && u.Ran && !u.Skipped && !u.Refused)
// @ ensures !u.Expected && (u.Phase == Active || u.Phase == Inactive) && !u.Restarting ==> res == Fine
// @ decreases
func Judge(u Unit) (res Verdict) {
	switch {
	case u.Restarting:
		return IsRestarting
	case u.Phase == Crashed && u.Exhausted:
		return IsExhausted
	case u.Phase == Crashed:
		return IsBroken
	case u.Phase == Unobserved:
		return NotObserved
	case !u.Expected || u.Phase == Active:
		return Fine
	case u.Phase == Starting:
		return IsStarting
	case u.Phase == Stopping:
		return IsStopping
	case u.Phase != Inactive:
		return NotObserved
	case u.Refused:
		return WasRefused
	case u.Skipped:
		return WasSkipped
	case u.Finite && u.Ran:
		return Fine
	}
	return IsStopped
}
