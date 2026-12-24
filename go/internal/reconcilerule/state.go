// Package reconcilerule holds the decisions of the reconciler: what the state of
// a unit means, when a failed step rolls the units back, and what the rollback
// does to each of them. internal/reconcile observes the units and acts.
package reconcilerule

/*@
ghost
decreases
pure func RunningSpec(state string) bool {
	return state == "active" || state == "reloading" || state == "refreshing"
}

ghost
decreases
pure func StableSpec(state string) bool {
	return state != "" && state != "activating" && state != "deactivating" && state != "reloading" && state != "refreshing"
}

ghost
decreases
pure func KnownSpec(code int, state string) bool {
	return code == 0 ? RunningSpec(state) :
		code == 3 ? (state == "inactive" || state == "failed" || state == "activating" || state == "deactivating" || state == "maintenance") :
		code == 4 && (state == "unknown" || state == "inactive")
}
@*/

// Observed returns the state that systemctl is-active reports, or "" when its
// exit status and its output do not belong together.
//
// @ ensures res == (KnownSpec(code, state) ? state : "")
// @ decreases
func Observed(code int, state string) (res string) {
	known := false
	switch code {
	case 0:
		known = Running(state)
	case 3:
		known = state == "inactive" || state == "failed" || state == "activating" || state == "deactivating" || state == "maintenance"
	case 4:
		known = state == "unknown" || state == "inactive"
	}
	if known {
		return state
	}
	return ""
}

// Running reports whether the unit does its work now.
//
// @ ensures res == RunningSpec(state)
// @ decreases
func Running(state string) (res bool) {
	return state == "active" || state == "reloading" || state == "refreshing"
}

// Stable reports whether a state is known and stays until something acts on the
// unit. Only such a state can be restored.
//
// @ ensures res == StableSpec(state)
// @ decreases
func Stable(state string) (res bool) {
	switch state {
	case "", "activating", "deactivating", "reloading", "refreshing":
		return false
	default:
		return true
	}
}

// Recovery is what an apply does about a unit that should run.
type Recovery int

const (
	// RecoveryNone leaves a unit alone that runs.
	RecoveryNone Recovery = iota
	// RecoveryQueue starts a unit that was only stopped.
	RecoveryQueue
	// RecoveryReport names a unit that failed, changes or cannot be read.
	RecoveryReport
)

// Recover decides about a unit that should run. A failed unit keeps its state:
// only its report shows that it failed.
//
// @ ensures res == RecoveryQueue ==> state == "inactive"
// @ ensures res == RecoveryNone ==> RunningSpec(state)
// @ ensures state == "failed" || state == "" ==> res == RecoveryReport
// @ decreases
func Recover(state string) (res Recovery) {
	if state == "inactive" {
		return RecoveryQueue
	}
	if Running(state) {
		return RecoveryNone
	}
	return RecoveryReport
}
