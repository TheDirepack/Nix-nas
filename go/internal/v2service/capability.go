package v2service

/*@
// HostTakeover names the capabilities that make a process the owner of the
// host, or let it reach data and devices no projection attached.
ghost
decreases
pure func HostTakeover(name string) bool {
	return name == "CAP_SYS_ADMIN" || name == "CAP_SYS_MODULE" || name == "CAP_SYS_RAWIO" ||
		name == "CAP_SYS_PTRACE" || name == "CAP_SYS_BOOT" || name == "CAP_SYS_TIME" ||
		name == "CAP_DAC_READ_SEARCH" || name == "CAP_BPF" || name == "CAP_PERFMON" ||
		name == "CAP_MAC_ADMIN" || name == "CAP_MAC_OVERRIDE" || name == "CAP_MKNOD" ||
		name == "CAP_SYSLOG" || name == "CAP_ALL"
}

// FileOwner names the capabilities that act on files and users. In a container
// they reach only what is mounted; in a unit on the host they reach everything.
ghost
decreases
pure func FileOwner(name string) bool {
	return name == "CAP_CHOWN" || name == "CAP_DAC_OVERRIDE" || name == "CAP_FOWNER" || name == "CAP_FSETID" ||
		name == "CAP_KILL" || name == "CAP_SETGID" || name == "CAP_SETUID" || name == "CAP_SETPCAP" ||
		name == "CAP_SETFCAP" || name == "CAP_SYS_CHROOT" || name == "CAP_AUDIT_WRITE"
}

// NetworkOwner names the capabilities that act on a whole network namespace.
ghost
decreases
pure func NetworkOwner(name string) bool { return name == "CAP_NET_ADMIN" || name == "CAP_NET_RAW" }

ghost
decreases
pure func CapabilitySpec(name string, container, isolated bool) bool {
	return name == "CAP_NET_BIND_SERVICE" || name == "CAP_IPC_LOCK" || name == "CAP_SYS_NICE" ||
		(container && FileOwner(name)) || (container && isolated && NetworkOwner(name))
}
@*/

// Capability reports whether a service may add a Linux capability. container is
// false for a unit on the host, isolated is true for a network of its own.
//
// @ ensures res == CapabilitySpec(name, container, isolated)
// @ ensures res ==> !HostTakeover(name)
// @ ensures res && !container ==> !FileOwner(name)
// @ ensures res && NetworkOwner(name) ==> container && isolated
// @ decreases
func Capability(name string, container, isolated bool) (res bool) {
	switch name {
	case "CAP_NET_BIND_SERVICE", "CAP_IPC_LOCK", "CAP_SYS_NICE":
		return true
	case "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID",
		"CAP_SETPCAP", "CAP_SETFCAP", "CAP_SYS_CHROOT", "CAP_AUDIT_WRITE":
		return container
	case "CAP_NET_ADMIN", "CAP_NET_RAW":
		return container && isolated
	}
	return false
}
