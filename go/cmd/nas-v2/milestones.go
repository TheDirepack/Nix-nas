package main

import (
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/healthrule"
	"github.com/TheDirepack/Nix-nas/go/internal/unitstate"
)

// The units of an application by what they do for it.
const (
	roleOwner      = "owner"
	roleSchedule   = "schedule"
	roleContainer  = "container"
	roleActivation = "activation"
	roleReadiness  = "readiness"
)

// A milestone that nothing observed is unknown, never a success.
const (
	milestoneYes     = "yes"
	milestoneNo      = "no"
	milestoneUnknown = "unknown"
)

const statusProperties = unitstate.Properties + ",MemoryCurrent"

// observedHealth reports a check that passed: the readiness gate of the running
// instance, or the last run of a job. A process that merely runs proves nothing.
func observedHealth(kind string, units []statusObject, states map[string]map[string]string) bool {
	var owner, gate map[string]string
	for _, unit := range units {
		name := statusString(unit["unit"], "")
		switch unit["role"] {
		case roleOwner:
			owner = states[name]
		case roleReadiness:
			gate = states[name]
		}
	}
	if kind == "job" {
		return owner["ActiveState"] == "inactive" && owner["Result"] == "success" &&
			unitstate.Monotonic(owner, "ExecMainStartTimestampMonotonic") != 0
	}
	passed := unitstate.Monotonic(gate, "ExecMainStartTimestampMonotonic")
	return owner["ActiveState"] == "active" && gate["ActiveState"] == "inactive" && gate["Result"] == "success" &&
		passed != 0 && passed >= unitstate.Monotonic(owner, "ActiveEnterTimestampMonotonic")
}

// observeMilestones answers how far the desired state of one application got:
// published as part of a generation, applied by a complete run, converged to the
// expected units, and healthy. expected names the units that must be active;
// on-demand owners and jobs are not among them.
func observeMilestones(row statusObject, states map[string]map[string]string, expected []string, applied bool) {
	published, problems := row["verified"] == true, []string{}
	if reason := statusString(row["skipped"], ""); reason != "" {
		applied = false
		problems = append(problems, "Left out: "+reason)
	} else if !published {
		problems = append(problems, "The saved state is not published; reconcile the applications")
	} else if !applied {
		problems = append(problems, "The published state was not applied completely")
	}
	applied = applied && published
	converged, healthy := milestoneNo, milestoneUnknown
	if applied {
		converged = milestoneYes
	}
	unitsValue := row["units"]
	units, _ := unitsValue.([]statusObject)
	broken := false
	for _, unit := range units {
		name, role := statusString(unit["unit"], ""), statusString(unit["role"], "")
		state, needed := states[name], slices.Contains(expected, name)
		unit["expected"], unit["result"] = needed, state["Result"]
		if state["ActiveState"] == "" {
			if needed && converged == milestoneYes {
				converged = milestoneUnknown
			}
			continue
		}
		// A gate ends when its check passed; observedHealth reads that result. A
		// container that only prepares something ends as well.
		problem, verdict := unitstate.Observe(name, state, needed && role != roleReadiness, role == roleContainer)
		if problem == "" && row["effectiveMode"] == "off" && role != roleReadiness && state["ActiveState"] != "inactive" {
			problem, needed = name+" still runs although the application is off", true
		}
		if problem == "" {
			continue
		}
		problems = append(problems, problem)
		broken = broken || healthrule.Broken(verdict)
		if needed {
			converged = milestoneNo
		}
	}
	if broken {
		healthy = milestoneNo
	} else if observedHealth(statusString(row["workloadKind"], ""), units, states) {
		healthy = milestoneYes
	}
	row["milestones"] = statusObject{"published": milestone(published), "applied": milestone(applied),
		"converged": converged, "healthy": healthy}
	row["problems"] = problems
	if len(problems) != 0 {
		row["statusLevel"] = "warning"
	}
}

func milestone(reached bool) string {
	if reached {
		return milestoneYes
	}
	return milestoneNo
}
