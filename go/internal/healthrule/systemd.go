package healthrule

import (
	"strconv"
)

// Properties are the operands of "systemctl show" that Observe needs.
const Properties = "Id,LoadState,ActiveState,SubState,Type,Result,NRestarts," +
	"ConditionResult,ConditionTimestampMonotonic,AssertResult,AssertTimestampMonotonic," +
	"ExecMainStartTimestampMonotonic,ActiveEnterTimestampMonotonic"

// UnitState holds the properties of one unit.
type UnitState = map[string]string

// Monotonic returns a time of the current boot, or 0 for an event that did not happen.
func Monotonic(state UnitState, property string) uint64 {
	value, _ := strconv.ParseUint(state[property], 10, 64)
	return value
}

func phase(activity string) Phase {
	switch activity {
	case "active", "reloading", "refreshing":
		return Active
	case "inactive":
		return Inactive
	case "failed":
		return Crashed
	case "activating":
		return Starting
	case "deactivating":
		return Stopping
	}
	return Unobserved
}

// Observe judges one unit. expected means that it must be active, finite that a
// successful run is enough. The problem is empty for a unit that is fine or
// that systemd did not report.
func Observe(name string, state UnitState, expected, finite bool) (problem string, verdict Verdict) {
	// systemd reports "no" for a check that it never made.
	unmet := func(check string) bool {
		return state[check+"Result"] == "no" && Monotonic(state, check+"TimestampMonotonic") != 0
	}
	verdict = Judge(Unit{
		Phase:      phase(state["ActiveState"]),
		Restarting: state["SubState"] == "auto-restart",
		Exhausted:  state["Result"] == "start-limit-hit",
		Skipped:    unmet("Condition"),
		Refused:    unmet("Assert"),
		Ran:        state["Result"] == "success" && Monotonic(state, "ExecMainStartTimestampMonotonic") != 0,
		Expected:   expected,
		Finite:     finite,
	})
	switch verdict {
	case NotObserved, Fine:
		return "", verdict
	case IsStarting:
		return name + " is starting", verdict
	case IsStopping:
		return name + " is stopping", verdict
	case WasSkipped:
		return name + " was skipped because a start condition is not met", verdict
	case WasRefused:
		return name + " was refused because a start assertion is not met", verdict
	case IsRestarting:
		return name + " failed and restarts (" + state["NRestarts"] + " so far)", verdict
	case IsExhausted:
		return name + " used up its start attempts; repair it, then start it again", verdict
	case IsBroken:
		if result := state["Result"]; result != "" && result != "success" {
			return name + " failed (" + result + ")", verdict
		}
		return name + " failed", verdict
	case IsStopped:
	}
	if state["LoadState"] == "not-found" {
		return name + " is not installed", verdict
	}
	return name + " is stopped", verdict
}
