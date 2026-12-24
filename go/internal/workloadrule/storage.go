// Package workloadrule holds the pure security decisions of Managed Services V2
// services: storage and credential attachments, runtime and workload shape,
// listener ports, network isolation, GPU passthrough and dependency edges.
// Every function is verified with Gobra; internal/appspec gathers the facts and
// acts only on the verdicts, keeping its error codes and messages.
package workloadrule

import (
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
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
	return claimrule.ContainsSpec(mounts, mount) ? AttachConflict :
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
// @ ensures res == AttachOK ==> !claimrule.ContainsSpec(mounts, mount)
// @ ensures res == AttachOK ==> runtime != "compose" || hasTarget
// @ ensures res == AttachOK ==> runtime != "vm" || hasTag
// @ decreases
func Attach(runtime string, mounts []string, mount string, hasTarget, hasTag bool) (res AttachFault) {
	if claimrule.Contains(mounts, mount) {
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

// Nobody is the user and group of a Python application that names none.
const Nobody = 65534

// PythonIdentity reports whether a Python application may run as uid and gid:
// never as root, and as a user of its own when it writes host storage.
//
// @ ensures res == (0 < uid && 0 < gid && (writes ==> uid != Nobody))
// @ decreases
func PythonIdentity(uid, gid int, writes bool) (res bool) {
	return 0 < uid && 0 < gid && (!writes || uid != Nobody)
}

/*@
ghost
decreases
pure func unitSuffixSpec(s string) bool {
	return strings.HasSuffix(s, ".service") || strings.HasSuffix(s, ".timer") || strings.HasSuffix(s, ".target") ||
		strings.HasSuffix(s, ".path") || strings.HasSuffix(s, ".socket") || strings.HasSuffix(s, ".mount")
}

// RunnableSpec holds for the unit types that an application can run as.
ghost
decreases
pure func RunnableSpec(s string) bool {
	return strings.HasSuffix(s, ".service") || strings.HasSuffix(s, ".target") || strings.HasSuffix(s, ".socket")
}

ghost
decreases
pure func generatedSpec(s string) bool { return strings.HasPrefix(s, GeneratedPrefix) }

// ReservedUnitSpec holds for the units that a document must not own: the init
// system, remote access and everything that is part of the appliance itself.
ghost
decreases
pure func ReservedUnitSpec(s string) bool {
	return strings.HasPrefix(s, "systemd-") || strings.HasPrefix(s, "init.") || strings.HasPrefix(s, "dbus") ||
		strings.HasPrefix(s, "polkit") || strings.HasPrefix(s, "getty") || strings.HasPrefix(s, "user@") ||
		strings.HasPrefix(s, "user-runtime-dir@") || strings.HasPrefix(s, "multi-user.") || strings.HasPrefix(s, "basic.") ||
		strings.HasPrefix(s, "sysinit.") || strings.HasPrefix(s, "default.") || strings.HasPrefix(s, "graphical.") ||
		strings.HasPrefix(s, "network") || strings.HasPrefix(s, "NetworkManager") || strings.HasPrefix(s, "local-fs") ||
		strings.HasPrefix(s, "remote-fs") || strings.HasPrefix(s, "sockets.") || strings.HasPrefix(s, "timers.") ||
		strings.HasPrefix(s, "paths.") || strings.HasPrefix(s, "shutdown.") || strings.HasPrefix(s, "reboot.") ||
		strings.HasPrefix(s, "poweroff.") || strings.HasPrefix(s, "halt.") || strings.HasPrefix(s, "emergency.") ||
		strings.HasPrefix(s, "rescue.") || strings.HasPrefix(s, "sshd") || strings.HasPrefix(s, "ssh.") ||
		strings.HasPrefix(s, "caddy") || strings.HasPrefix(s, "firewalld") || strings.HasPrefix(s, "nftables") ||
		strings.HasPrefix(s, "cockpit") || strings.HasPrefix(s, "postgresql") || strings.HasPrefix(s, "podman.") ||
		 strings.HasPrefix(s, "zfs") || strings.HasPrefix(s, "zpool") || strings.HasPrefix(s, "nscd") || strings.HasPrefix(s, "nsncd") ||
		strings.HasPrefix(s, "nix-") || strings.HasPrefix(s, "nixos-") || strings.HasPrefix(s, "kexec.") || strings.HasPrefix(s, "umount.") ||
		strings.HasPrefix(s, "final.") || strings.HasPrefix(s, "exit.") || strings.HasPrefix(s, "sleep.") || strings.HasPrefix(s, "suspend") ||
		strings.HasPrefix(s, "hibernate") || strings.HasPrefix(s, "initrd") || strings.HasPrefix(s, "local.") || strings.HasPrefix(s, "audit") ||
		strings.HasPrefix(s, "wpa_supplicant") || strings.HasPrefix(s, "dhcpcd") || strings.HasPrefix(s, "resolvconf") || strings.HasPrefix(s, "kmod") ||
		strings.HasPrefix(s, "modprobe@") || strings.HasPrefix(s, "mdmonitor") || strings.HasPrefix(s, "cryptsetup") || strings.HasPrefix(s, "swap.") ||
		 strings.HasPrefix(s, "authentik") ||
		strings.HasPrefix(s, "nas-") || strings.HasPrefix(s, "libvirt") || strings.HasPrefix(s, "virt") ||
		strings.HasPrefix(s, "restic-") || strings.HasPrefix(s, "backup-vaultwarden") || strings.HasPrefix(s, "sanoid") ||
		strings.HasPrefix(s, "syncoid") || strings.HasPrefix(s, "grafana") || strings.HasPrefix(s, "victoriametrics") ||
		strings.HasPrefix(s, "telegraf") || strings.HasPrefix(s, "vmalert") || strings.HasPrefix(s, "alertmanager") ||
		strings.HasPrefix(s, "ntfy") || strings.HasPrefix(s, "smartd") || strings.HasPrefix(s, "ups")
}
@*/

// GeneratedPrefix starts the name of every unit that V2 generates itself.
const GeneratedPrefix = "nas-v2-"

// ReservedUnit reports whether a document must not own the unit.
//
// @ ensures res == ReservedUnitSpec(unit)
// @ decreases
func ReservedUnit(unit string) (res bool) {
	return strings.HasPrefix(unit, "systemd-") || strings.HasPrefix(unit, "init.") || strings.HasPrefix(unit, "dbus") ||
		strings.HasPrefix(unit, "polkit") || strings.HasPrefix(unit, "getty") || strings.HasPrefix(unit, "user@") ||
		strings.HasPrefix(unit, "user-runtime-dir@") || strings.HasPrefix(unit, "multi-user.") || strings.HasPrefix(unit, "basic.") ||
		strings.HasPrefix(unit, "sysinit.") || strings.HasPrefix(unit, "default.") || strings.HasPrefix(unit, "graphical.") ||
		strings.HasPrefix(unit, "network") || strings.HasPrefix(unit, "NetworkManager") || strings.HasPrefix(unit, "local-fs") ||
		strings.HasPrefix(unit, "remote-fs") || strings.HasPrefix(unit, "sockets.") || strings.HasPrefix(unit, "timers.") ||
		strings.HasPrefix(unit, "paths.") || strings.HasPrefix(unit, "shutdown.") || strings.HasPrefix(unit, "reboot.") ||
		strings.HasPrefix(unit, "poweroff.") || strings.HasPrefix(unit, "halt.") || strings.HasPrefix(unit, "emergency.") ||
		strings.HasPrefix(unit, "rescue.") || strings.HasPrefix(unit, "sshd") || strings.HasPrefix(unit, "ssh.") ||
		strings.HasPrefix(unit, "caddy") || strings.HasPrefix(unit, "firewalld") || strings.HasPrefix(unit, "nftables") ||
		strings.HasPrefix(unit, "cockpit") || strings.HasPrefix(unit, "postgresql") || strings.HasPrefix(unit, "podman.") ||
		strings.HasPrefix(unit, "zfs") || strings.HasPrefix(unit, "zpool") || strings.HasPrefix(unit, "nscd") || strings.HasPrefix(unit, "nsncd") ||
		strings.HasPrefix(unit, "nix-") || strings.HasPrefix(unit, "nixos-") || strings.HasPrefix(unit, "kexec.") || strings.HasPrefix(unit, "umount.") ||
		strings.HasPrefix(unit, "final.") || strings.HasPrefix(unit, "exit.") || strings.HasPrefix(unit, "sleep.") || strings.HasPrefix(unit, "suspend") ||
		strings.HasPrefix(unit, "hibernate") || strings.HasPrefix(unit, "initrd") || strings.HasPrefix(unit, "local.") || strings.HasPrefix(unit, "audit") ||
		strings.HasPrefix(unit, "wpa_supplicant") || strings.HasPrefix(unit, "dhcpcd") || strings.HasPrefix(unit, "resolvconf") || strings.HasPrefix(unit, "kmod") ||
		strings.HasPrefix(unit, "modprobe@") || strings.HasPrefix(unit, "mdmonitor") || strings.HasPrefix(unit, "cryptsetup") || strings.HasPrefix(unit, "swap.") ||
		strings.HasPrefix(unit, "authentik") ||
		strings.HasPrefix(unit, "nas-") || strings.HasPrefix(unit, "libvirt") || strings.HasPrefix(unit, "virt") ||
		strings.HasPrefix(unit, "restic-") || strings.HasPrefix(unit, "backup-vaultwarden") || strings.HasPrefix(unit, "sanoid") ||
		strings.HasPrefix(unit, "syncoid") || strings.HasPrefix(unit, "grafana") || strings.HasPrefix(unit, "victoriametrics") ||
		strings.HasPrefix(unit, "telegraf") || strings.HasPrefix(unit, "vmalert") || strings.HasPrefix(unit, "alertmanager") ||
		strings.HasPrefix(unit, "ntfy") || strings.HasPrefix(unit, "smartd") || strings.HasPrefix(unit, "ups")
}

// Unit admits the runtime unit of a systemd service: a syspath unit name of
// a type that an application can run as, neither reserved for the appliance nor in
// the namespace of the units V2 generates. A document that names such a unit
// would otherwise get a drop-in on it and its start and stop.
//
// @ ensures res == (syspath.UnitSpec(unit) && unitSuffixSpec(unit) && RunnableSpec(unit) && !ReservedUnitSpec(unit) && !generatedSpec(unit))
// @ decreases
func Unit(unit string) (res bool) {
	if _, err := syspath.NewUnit(unit); err != nil {
		return false
	}
	if !strings.HasSuffix(unit, ".service") && !strings.HasSuffix(unit, ".target") && !strings.HasSuffix(unit, ".socket") {
		return false
	}
	return !ReservedUnit(unit) && !strings.HasPrefix(unit, GeneratedPrefix)
}

// Owned admits a unit that the V2 projection may link or control: a unit V2
// generated, or one a document may adopt.
//
// @ ensures res == (syspath.UnitSpec(unit) && unitSuffixSpec(unit) && (generatedSpec(unit) || !ReservedUnitSpec(unit)))
// @ decreases
func Owned(unit string) (res bool) {
	if _, err := syspath.NewUnit(unit); err != nil {
		return false
	}
	return strings.HasPrefix(unit, GeneratedPrefix) || !ReservedUnit(unit)
}
