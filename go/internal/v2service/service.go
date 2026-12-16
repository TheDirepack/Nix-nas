package v2service

import "github.com/TheDirepack/Nix-nas/go/internal/v2policy"

/*@
ghost
decreases
pure func pciAt(s string) bool {
	return len(s) >= 4 && s[0] == 'p' && s[1] == 'c' && s[2] == 'i' && s[3] == ':'
}

ghost
decreases
pure func AcceleratorSpec(runtime, mode, device string, hasTarget bool) AcceleratorFault {
	return runtime == "vm" ? ((mode != "passthrough" || !pciAt(device)) ? AcceleratorPassthrough : AcceleratorOK) :
		(runtime == "compose" && !hasTarget) ? AcceleratorTarget :
		mode == "passthrough" ? AcceleratorMode :
		AcceleratorOK
}

ghost
decreases
pure func WorkloadSpec(kind string, onDemand, hasActivation, hasIdle bool, schedules int, runtime string) WorkloadFault {
	return kind == "daemon" ?
		((onDemand && !hasIdle) ? WorkloadIdle : schedules > 0 ? WorkloadSchedules : WorkloadOK) :
		kind == "job" ?
		((hasActivation || hasIdle) ? WorkloadJob : WorkloadOK) :
		kind == "session" ?
		((hasActivation || hasIdle || schedules >= 0) ? WorkloadSession : runtime != "oci" ? WorkloadRuntime : WorkloadOK) :
		WorkloadOK
}
@*/

// AcceleratorFault is the first reason a GPU request is refused.
type AcceleratorFault int

const (
	AcceleratorOK AcceleratorFault = iota
	AcceleratorPassthrough
	AcceleratorTarget
	AcceleratorMode
)

// Accelerator checks one GPU request. A VM gets a GPU only by passthrough of
// an explicitly selected PCI device, a Compose request names its target
// service, and passthrough is refused for every runtime but a VM.
//
// @ ensures res == AcceleratorSpec(runtime, mode, device, hasTarget)
// @ ensures res == AcceleratorOK && mode == "passthrough" ==> runtime == "vm" && pciAt(device)
// @ ensures res == AcceleratorOK && runtime == "vm" ==> mode == "passthrough" && pciAt(device)
// @ ensures res == AcceleratorOK && runtime == "compose" ==> hasTarget
// @ decreases
func Accelerator(runtime, mode, device string, hasTarget bool) (res AcceleratorFault) {
	if runtime == "vm" {
		if mode != "passthrough" || len(device) < 4 || device[0] != 'p' || device[1] != 'c' || device[2] != 'i' || device[3] != ':' {
			return AcceleratorPassthrough
		}
		return AcceleratorOK
	}
	if runtime == "compose" && !hasTarget {
		return AcceleratorTarget
	}
	if mode == "passthrough" {
		return AcceleratorMode
	}
	return AcceleratorOK
}

// WorkloadFault is the first reason a workload lifecycle is refused.
type WorkloadFault int

const (
	WorkloadOK WorkloadFault = iota
	WorkloadIdle
	WorkloadSchedules
	WorkloadJob
	WorkloadSession
	WorkloadRuntime
)

// Workload checks the lifecycle fields of a workload kind. schedules is the
// number of declared schedules, or -1 when the field is absent. An on-demand
// daemon needs an idle timeout and no schedule, a job has no daemon fields,
// and a session has no lifecycle fields and runs as a direct OCI container.
//
// @ ensures res == WorkloadSpec(kind, onDemand, hasActivation, hasIdle, schedules, runtime)
// @ ensures res == WorkloadOK && kind == "session" ==> runtime == "oci" && !hasActivation && !hasIdle && schedules < 0
// @ ensures res == WorkloadOK && kind == "job" ==> !hasActivation && !hasIdle
// @ ensures res == WorkloadOK && kind == "daemon" ==> (!onDemand || hasIdle) && schedules <= 0
// @ decreases
func Workload(kind string, onDemand, hasActivation, hasIdle bool, schedules int, runtime string) (res WorkloadFault) {
	switch kind {
	case "daemon":
		if onDemand && !hasIdle {
			return WorkloadIdle
		}
		if schedules > 0 {
			return WorkloadSchedules
		}
	case "job":
		if hasActivation || hasIdle {
			return WorkloadJob
		}
	case "session":
		if hasActivation || hasIdle || schedules >= 0 {
			return WorkloadSession
		}
		if runtime != "oci" {
			return WorkloadRuntime
		}
	}
	return WorkloadOK
}

// DependencyFault is the first reason a dependency edge is refused.
type DependencyFault int

const (
	DependencyOK DependencyFault = iota
	DependencySelf
	DependencyDuplicate
	DependencyUnknown
	DependencyDisabled
	DependencyCondition
)

/*@
ghost
requires acc(earlier, _)
decreases
pure func DependencySpec(id, target string, earlier []string, known, enabled, targetEnabled bool, condition, targetKind string, targetReady bool) DependencyFault {
	return target == id ? DependencySelf :
		v2policy.ContainsSpec(earlier, target) ? DependencyDuplicate :
		!known ? DependencyUnknown :
		(enabled && !targetEnabled) ? DependencyDisabled :
		(condition == "completed" && targetKind != "job") ? DependencyCondition :
		(condition == "ready" && (targetKind == "job" || !targetReady)) ? DependencyCondition :
		DependencyOK
}
@*/

// Dependency checks one edge from service id to target against the targets
// the service already depends on. targetReady says the target declares
// readiness probes.
//
// @ requires acc(earlier, 1/2)
// @ ensures acc(earlier, 1/2)
// @ ensures res == DependencySpec(id, target, earlier, known, enabled, targetEnabled, condition, targetKind, targetReady)
// @ ensures res == DependencyOK ==> target != id && !v2policy.ContainsSpec(earlier, target) && known
// @ ensures res == DependencyOK ==> !enabled || targetEnabled
// @ ensures res == DependencyOK && condition == "completed" ==> targetKind == "job"
// @ ensures res == DependencyOK && condition == "ready" ==> targetKind != "job" && targetReady
// @ decreases
func Dependency(id, target string, earlier []string, known, enabled, targetEnabled bool, condition, targetKind string, targetReady bool) (res DependencyFault) {
	if target == id {
		return DependencySelf
	}
	if v2policy.Contains(earlier, target) {
		return DependencyDuplicate
	}
	if !known {
		return DependencyUnknown
	}
	if enabled && !targetEnabled {
		return DependencyDisabled
	}
	if condition == "completed" && targetKind != "job" {
		return DependencyCondition
	}
	if condition == "ready" && (targetKind == "job" || !targetReady) {
		return DependencyCondition
	}
	return DependencyOK
}
