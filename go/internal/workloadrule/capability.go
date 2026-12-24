package workloadrule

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
		name == "CAP_KILL" || name == "CAP_SETGID" || name == "CAP_SETUID"
}

// NetworkOwner names the capabilities that act on a whole network namespace.
ghost
decreases
pure func NetworkOwner(name string) bool { return name == "CAP_NET_ADMIN" || name == "CAP_NET_RAW" }

ghost
decreases
pure func CapabilitySpec(name string, container, isolated bool) bool {
	return name == "CAP_NET_BIND_SERVICE" || name == "CAP_IPC_LOCK" || name == "CAP_SYS_NICE" ||
		(container && (FileOwner(name) || name == "CAP_SYS_CHROOT")) || (container && isolated && NetworkOwner(name))
}

// Namespaced holds for a capability that counts in a user namespace of its own.
// The kernel asks for the others in the user namespace of the host, and for the
// network ones in the namespace that owns the network.
ghost
decreases
pure func Namespaced(name string, isolated bool) bool {
	return FileOwner(name) || name == "CAP_SYS_CHROOT" || (isolated && (NetworkOwner(name) || name == "CAP_NET_BIND_SERVICE"))
}
@*/

// Grants returns the Linux capabilities of a named class, and whether a service
// may have that class. container is false for a unit on the host, isolated is
// true for a network of its own, own for a user namespace of its own, in which
// a class without effect is refused. The schema lists the same names.
//
// @ ensures acc(names)
// @ ensures ok == (len(names) != 0)
// @ ensures forall i int :: { names[i] } 0 <= i && i < len(names) ==> CapabilitySpec(names[i], container, isolated)
// @ ensures forall i int :: { names[i] } 0 <= i && i < len(names) ==> !HostTakeover(names[i])
// @ ensures own ==> forall i int :: { names[i] } 0 <= i && i < len(names) ==> Namespaced(names[i], isolated)
// @ decreases
func Grants(class string, container, isolated, own bool) (names []string, ok bool) {
	switch class {
	case "bind-low-ports":
		if !own || isolated {
			names = []string{"CAP_NET_BIND_SERVICE"}
		}
	case "lock-memory":
		if !own {
			names = []string{"CAP_IPC_LOCK"}
		}
	case "realtime":
		if !own {
			names = []string{"CAP_SYS_NICE"}
		}
	case "own-files":
		if container {
			names = []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID"}
		}
	case "switch-user":
		if container {
			names = []string{"CAP_KILL", "CAP_SETGID", "CAP_SETUID"}
		}
	case "nested-sandbox":
		if container {
			names = []string{"CAP_SYS_CHROOT"}
		}
	case "administer-network":
		if container && isolated {
			names = []string{"CAP_NET_ADMIN", "CAP_NET_RAW"}
		}
	}
	return names, len(names) != 0
}
