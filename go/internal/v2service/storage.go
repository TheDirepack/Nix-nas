// Package v2service holds the pure security decisions of Managed Services V2
// services: storage and credential attachments, runtime and workload shape,
// listener ports, network isolation, GPU passthrough and dependency edges.
// Every function is verified with Gobra; internal/v2spec gathers the facts and
// acts only on the verdicts, keeping its error codes and messages.
package v2service

import (
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2policy"
)

/*@
ghost
decreases
pure func userAt(s string, i int) bool {
	return 0 <= i && i+6 <= len(s) && s[i] == '{' && s[i+1] == 'u' && s[i+2] == 's' && s[i+3] == 'e' &&
		s[i+4] == 'r' && s[i+5] == '}'
}

ghost
decreases
pure func instanceAt(s string, i int) bool {
	return 0 <= i && i+10 <= len(s) && s[i] == '{' && s[i+1] == 'i' && s[i+2] == 'n' && s[i+3] == 's' &&
		s[i+4] == 't' && s[i+5] == 'a' && s[i+6] == 'n' && s[i+7] == 'c' && s[i+8] == 'e' && s[i+9] == '}'
}

// TemplateSpec: user and instance scoped storage names its variable.
ghost
decreases
pure func TemplateSpec(scope, template string) bool {
	return (scope == "user" ==> exists i int :: { userAt(template, i) } 0 <= i && i < len(template) && userAt(template, i)) &&
		(scope == "instance" ==> exists i int :: { instanceAt(template, i) } 0 <= i && i < len(template) && instanceAt(template, i))
}

ghost
decreases
pure func backedUpSpec(stateClass string, enabled bool) bool {
	return (stateClass == "cache" || stateClass == "ephemeral") && enabled
}

ghost
decreases
pure func ResourceSpec(scope, template, stateClass string, enabled bool, consistency string, hasDataset bool) ResourceFault {
	return !TemplateSpec(scope, template) ? ResourceTemplate :
		backedUpSpec(stateClass, enabled) ? ResourceBackupClass :
		(consistency == "zfs-snapshot" && !hasDataset) ? ResourceBackupConsistency :
		ResourceOK
}

ghost
requires acc(mounts, _)
decreases
pure func AttachSpec(runtime string, mounts []string, mount string, hasTarget, hasTag bool) AttachFault {
	return v2policy.ContainsSpec(mounts, mount) ? AttachConflict :
		(runtime == "compose" && !hasTarget) ? AttachTarget :
		(runtime == "vm" && !hasTag) ? AttachVMTag :
		AttachOK
}
@*/

// ResourceFault is the first reason a storage resource is refused.
type ResourceFault int

const (
	ResourceOK ResourceFault = iota
	ResourceTemplate
	ResourceBackupClass
	ResourceBackupConsistency
)

// @ ensures res == (exists i int :: { userAt(s, i) } 0 <= i && i < len(s) && userAt(s, i))
// @ decreases
func hasUser(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { userAt(s, j) } 0 <= j && j < i ==> !userAt(s, j)
	// @ decreases len(s) - i
	for i := 0; i+6 <= len(s); i++ {
		if s[i] == '{' && s[i+1] == 'u' && s[i+2] == 's' && s[i+3] == 'e' && s[i+4] == 'r' && s[i+5] == '}' {
			// @ assert userAt(s, i)
			return true
		}
	}
	// @ assert forall j int :: { userAt(s, j) } 0 <= j && j < len(s) ==> !userAt(s, j)
	return false
}

// @ ensures res == (exists i int :: { instanceAt(s, i) } 0 <= i && i < len(s) && instanceAt(s, i))
// @ decreases
func hasInstance(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { instanceAt(s, j) } 0 <= j && j < i ==> !instanceAt(s, j)
	// @ decreases len(s) - i
	for i := 0; i+10 <= len(s); i++ {
		if s[i] == '{' && s[i+1] == 'i' && s[i+2] == 'n' && s[i+3] == 's' && s[i+4] == 't' &&
			s[i+5] == 'a' && s[i+6] == 'n' && s[i+7] == 'c' && s[i+8] == 'e' && s[i+9] == '}' {
			// @ assert instanceAt(s, i)
			return true
		}
	}
	// @ assert forall j int :: { instanceAt(s, j) } 0 <= j && j < len(s) ==> !instanceAt(s, j)
	return false
}

// Resource checks a storage resource: a scoped resource names its scope
// variable in the path template, and cache or ephemeral state is never backed
// up. ZFS snapshot consistency needs a dataset.
//
// @ ensures res == ResourceSpec(scope, template, stateClass, backupEnabled, consistency, hasDataset)
// @ ensures res == ResourceOK ==> TemplateSpec(scope, template) && !backedUpSpec(stateClass, backupEnabled)
// @ ensures res == ResourceOK ==> consistency != "zfs-snapshot" || hasDataset
// @ decreases
func Resource(scope, template, stateClass string, backupEnabled bool, consistency string, hasDataset bool) (res ResourceFault) {
	templated := true
	switch scope {
	case "user":
		templated = hasUser(template)
	case "instance":
		templated = hasInstance(template)
	}
	if !templated {
		return ResourceTemplate
	}
	if (stateClass == "cache" || stateClass == "ephemeral") && backupEnabled {
		return ResourceBackupClass
	}
	if consistency == "zfs-snapshot" && !hasDataset {
		return ResourceBackupConsistency
	}
	return ResourceOK
}

// AttachFault is the first reason a storage attachment is refused.
type AttachFault int

const (
	AttachOK AttachFault = iota
	AttachConflict
	AttachTarget
	AttachVMTag
)

// Attach checks one storage attachment against the mount targets the service
// already uses. Admission means the target is new, so a service's mounts are
// pairwise distinct, and that a Compose attachment names its service and a VM
// attachment its virtiofs tag.
//
// @ requires acc(mounts, 1/2)
// @ ensures acc(mounts, 1/2)
// @ ensures res == AttachSpec(runtime, mounts, mount, hasTarget, hasTag)
// @ ensures res == AttachOK ==> !v2policy.ContainsSpec(mounts, mount)
// @ ensures res == AttachOK ==> runtime != "compose" || hasTarget
// @ ensures res == AttachOK ==> runtime != "vm" || hasTag
// @ decreases
func Attach(runtime string, mounts []string, mount string, hasTarget, hasTag bool) (res AttachFault) {
	if v2policy.Contains(mounts, mount) {
		return AttachConflict
	}
	if runtime == "compose" && !hasTarget {
		return AttachTarget
	}
	if runtime == "vm" && !hasTag {
		return AttachVMTag
	}
	return AttachOK
}

// CredentialFile reports whether a file credential names its mount path.
//
// @ ensures res == (use != "file" || hasMount)
// @ decreases
func CredentialFile(use string, hasMount bool) (res bool) {
	return use != "file" || hasMount
}

// ComposeTarget reports whether a Compose attachment names its target
// service; other runtimes need none.
//
// @ ensures res == (runtime != "compose" || hasTarget)
// @ decreases
func ComposeTarget(runtime string, hasTarget bool) (res bool) {
	return runtime != "compose" || hasTarget
}

// Executable reports whether an exec runtime's clean absolute command path
// names a file rather than the root directory.
//
// @ ensures res == (executable != "/")
// @ decreases
func Executable(executable string) (res bool) { return executable != "/" }

/*@
ghost
decreases
pure func unitSuffixSpec(s string) bool {
	return strings.HasSuffix(s, ".service") || strings.HasSuffix(s, ".timer") || strings.HasSuffix(s, ".target") ||
		strings.HasSuffix(s, ".path") || strings.HasSuffix(s, ".socket") || strings.HasSuffix(s, ".mount")
}
@*/

// Unit admits a systemd runtime unit: a syspath unit name of one of the six
// unit types.
//
// @ ensures res ==> syspath.UnitSpec(unit) && unitSuffixSpec(unit)
// @ decreases
func Unit(unit string) (res bool) {
	if _, err := syspath.NewUnit(unit); err != nil {
		return false
	}
	return strings.HasSuffix(unit, ".service") || strings.HasSuffix(unit, ".timer") || strings.HasSuffix(unit, ".target") ||
		strings.HasSuffix(unit, ".path") || strings.HasSuffix(unit, ".socket") || strings.HasSuffix(unit, ".mount")
}
