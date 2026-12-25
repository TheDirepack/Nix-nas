package workloadrule

import (
	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
)

/*@
ghost
decreases
pure func hexByteSpec(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

// pciAt is the selector grammar pci:DDDD:BB:SS.F of the libvirt projection.
ghost
decreases
pure func pciAt(s string) bool {
	return len(s) == 16 && s[0] == 'p' && s[1] == 'c' && s[2] == 'i' && s[3] == ':' &&
		hexByteSpec(s[4]) && hexByteSpec(s[5]) && hexByteSpec(s[6]) && hexByteSpec(s[7]) && s[8] == ':' &&
		hexByteSpec(s[9]) && hexByteSpec(s[10]) && s[11] == ':' &&
		hexByteSpec(s[12]) && hexByteSpec(s[13]) && s[14] == '.' && '0' <= s[15] && s[15] <= '7'
}

ghost
decreases
pure func AcceleratorSpec(runtime, mode, device string, hasTarget bool) AcceleratorFault {
	return runtime == "vm" ? ((mode != "passthrough" || !pciAt(device)) ? AcceleratorPassthrough : AcceleratorOK) :
		(runtime == "compose" && !hasTarget) ? AcceleratorTarget :
		mode != "shared" ? AcceleratorMode :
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
		WorkloadKind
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

// isHexByte reports whether c is a hexadecimal digit.
//
// @ ensures res == hexByteSpec(c)
// @ decreases
func isHexByte(c byte) (res bool) {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

// PCISelector reports whether s is a full PCI address selector,
// pci:domain:bus:slot.function, the form the libvirt projection accepts.
//
// @ ensures res == pciAt(s)
// @ decreases
func PCISelector(s string) (res bool) {
	return len(s) == 16 && s[0] == 'p' && s[1] == 'c' && s[2] == 'i' && s[3] == ':' &&
		isHexByte(s[4]) && isHexByte(s[5]) && isHexByte(s[6]) && isHexByte(s[7]) && s[8] == ':' &&
		isHexByte(s[9]) && isHexByte(s[10]) && s[11] == ':' &&
		isHexByte(s[12]) && isHexByte(s[13]) && s[14] == '.' && '0' <= s[15] && s[15] <= '7'
}

// Accelerator checks one GPU request. A VM gets a GPU only by passthrough of
// an explicitly selected PCI address, a Compose request names its target
// service, and non-VM runtimes require shared mode.
//
// @ ensures res == AcceleratorSpec(runtime, mode, device, hasTarget)
// @ ensures res == AcceleratorOK && mode == "passthrough" ==> runtime == "vm" && pciAt(device)
// @ ensures res == AcceleratorOK && runtime == "vm" ==> mode == "passthrough" && pciAt(device)
// @ ensures res == AcceleratorOK && runtime != "vm" ==> mode == "shared"
// @ ensures res == AcceleratorOK && runtime == "compose" ==> hasTarget
// @ decreases
func Accelerator(runtime, mode, device string, hasTarget bool) (res AcceleratorFault) {
	if runtime == "vm" {
		if mode != "passthrough" || !PCISelector(device) {
			return AcceleratorPassthrough
		}
		return AcceleratorOK
	}
	if runtime == "compose" && !hasTarget {
		return AcceleratorTarget
	}
	if mode != "shared" {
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
	WorkloadKind
)

// Workload checks the lifecycle fields of a workload kind. schedules is the
// number of declared schedules, or -1 when the field is absent. An on-demand
// daemon needs an idle timeout and no schedule, a job has no daemon fields,
// and a session has no lifecycle fields and runs as a direct OCI container.
// Any other kind is refused.
//
// @ ensures res == WorkloadSpec(kind, onDemand, hasActivation, hasIdle, schedules, runtime)
// @ ensures res == WorkloadOK ==> kind == "daemon" || kind == "job" || kind == "session"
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
	default:
		return WorkloadKind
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
		claimrule.ContainsSpec(earlier, target) ? DependencyDuplicate :
		!known ? DependencyUnknown :
		(enabled && !targetEnabled) ? DependencyDisabled :
		(condition != "started" && condition != "ready" && condition != "completed") ? DependencyCondition :
		(condition == "completed" && targetKind != "job") ? DependencyCondition :
		(condition == "ready" && (targetKind == "job" || !targetReady)) ? DependencyCondition :
		DependencyOK
}
@*/

// Dependency checks one edge from service id to target against the targets
// the service already depends on. The condition is one of started, ready and
// completed. targetReady says the target declares
// readiness probes.
//
// @ requires acc(earlier, 1/2)
// @ ensures acc(earlier, 1/2)
// @ ensures res == DependencySpec(id, target, earlier, known, enabled, targetEnabled, condition, targetKind, targetReady)
// @ ensures res == DependencyOK ==> target != id && !claimrule.ContainsSpec(earlier, target) && known
// @ ensures res == DependencyOK ==> !enabled || targetEnabled
// @ ensures res == DependencyOK ==> condition == "started" || condition == "ready" || condition == "completed"
// @ ensures res == DependencyOK && condition == "completed" ==> targetKind == "job"
// @ ensures res == DependencyOK && condition == "ready" ==> targetKind != "job" && targetReady
// @ decreases
func Dependency(id, target string, earlier []string, known, enabled, targetEnabled bool, condition, targetKind string, targetReady bool) (res DependencyFault) {
	if target == id {
		return DependencySelf
	}
	if claimrule.Contains(earlier, target) {
		return DependencyDuplicate
	}
	if !known {
		return DependencyUnknown
	}
	if enabled && !targetEnabled {
		return DependencyDisabled
	}
	if condition != "started" && condition != "ready" && condition != "completed" {
		return DependencyCondition
	}
	if condition == "completed" && targetKind != "job" {
		return DependencyCondition
	}
	if condition == "ready" && (targetKind == "job" || !targetReady) {
		return DependencyCondition
	}
	return DependencyOK
}
