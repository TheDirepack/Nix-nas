// Package unitstate reads what systemd reports about a unit and says in one
// sentence why it is not in the state that it must have.
package unitstate

import (
	"fmt"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/healthrule"
)

// Properties are the operands of "systemctl show" that Observe needs.
const Properties = "Id,LoadState,ActiveState,SubState,Type,Result,NRestarts," +
	"ConditionResult,ConditionTimestampMonotonic,AssertResult,AssertTimestampMonotonic," +
	"ExecMainStartTimestampMonotonic,ActiveEnterTimestampMonotonic"

// State holds the properties of one unit.
type State = map[string]string

// Monotonic returns a time of the current boot, or 0 for an event that did not happen.
func Monotonic(state State, property string) uint64 {
	value, _ := strconv.ParseUint(state[property], 10, 64)
	return value
}

func phase(activity string) healthrule.Phase {
	switch activity {
	case "active", "reloading", "refreshing":
		return healthrule.Active
	case "inactive":
		return healthrule.Inactive
	case "failed":
		return healthrule.Crashed
	case "activating":
		return healthrule.Starting
	case "deactivating":
		return healthrule.Stopping
	}
	return healthrule.Unobserved
}

// Observe judges one unit. expected means that it must be active, finite that a
// successful run is enough. The problem is empty for a unit that is fine or
// that systemd did not report.
func Observe(name string, state State, expected, finite bool) (problem string, verdict healthrule.Verdict) {
	// systemd reports "no" for a check that it never made.
	unmet := func(check string) bool {
		return state[check+"Result"] == "no" && Monotonic(state, check+"TimestampMonotonic") != 0
	}
	verdict = healthrule.Judge(healthrule.Unit{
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
	case healthrule.NotObserved, healthrule.Fine:
		return "", verdict
	case healthrule.IsStarting:
		return name + " is starting", verdict
	case healthrule.IsStopping:
		return name + " is stopping", verdict
	case healthrule.WasSkipped:
		return name + " was skipped because a start condition is not met", verdict
	case healthrule.WasRefused:
		return name + " was refused because a start assertion is not met", verdict
	case healthrule.IsRestarting:
		return fmt.Sprintf("%s failed and restarts (%s so far)", name, state["NRestarts"]), verdict
	case healthrule.IsExhausted:
		return name + " used up its start attempts; repair it, then start it again", verdict
	case healthrule.IsBroken:
		if result := state["Result"]; result != "" && result != "success" {
			return fmt.Sprintf("%s failed (%s)", name, result), verdict
		}
		return name + " failed", verdict
	case healthrule.IsStopped:
	}
	if state["LoadState"] == "not-found" {
		return name + " is not installed", verdict
	}
	return name + " is stopped", verdict
}
