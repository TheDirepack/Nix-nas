package workloadrule

import "github.com/TheDirepack/Nix-nas/go/internal/firewallrule"

// ListenerFault is the first reason a listener is refused.
type ListenerFault int

const (
	ListenerOK ListenerFault = iota
	ListenerRange
	ListenerTargetPort
	ListenerReserved
	ListenerProtocol
)

/*@
ghost
decreases
pure func ListenerSpec(single bool, first, last int, hasTarget bool, protocol string) ListenerFault {
	return (first < 1 || last > 65535 || last < first || (single && first != last)) ? ListenerRange :
		(protocol != "tcp" && protocol != "udp") ? ListenerProtocol :
		(!single && hasTarget) ? ListenerTargetPort :
		firewallrule.ClaimsSpec(first, last, protocol) ? ListenerReserved :
		ListenerOK
}
@*/

// Listener checks a TCP or UDP listener's exposed ports. The bounds form a
// valid port range, a single port has equal bounds, and only a single port
// may be remapped. The range excludes management ports for its protocol.
//
// @ ensures res == ListenerSpec(single, first, last, hasTarget, protocol)
// @ ensures res == ListenerOK ==> 1 <= first && first <= last && last <= 65535
// @ ensures res == ListenerOK ==> (single ? first == last : !hasTarget)
// @ ensures res == ListenerOK ==> protocol == "tcp" || protocol == "udp"
// @ ensures res == ListenerOK ==> forall p int :: { firewallrule.ManagementSpec(p, protocol) } first <= p && p <= last ==> !firewallrule.ManagementSpec(p, protocol)
// @ decreases
func Listener(single bool, first, last int, hasTarget bool, protocol string) (res ListenerFault) {
	if first < 1 || last > 65535 || last < first || (single && first != last) {
		return ListenerRange
	}
	if protocol != "tcp" && protocol != "udp" {
		return ListenerProtocol
	}
	if !single && hasTarget {
		return ListenerTargetPort
	}
	if firewallrule.ClaimsManagement(first, last, protocol) {
		return ListenerReserved
	}
	return ListenerOK
}

// NetworkFault is the first reason a service's network policy is refused.
type NetworkFault int

const (
	NetworkOK NetworkFault = iota
	NetworkBoth
	NetworkUnknownProfile
	NetworkVLAN
	NetworkVLANRuntime
	NetworkSessionEndpoints
	NetworkIsolatedRuntime
)

/*@
ghost
decreases
pure func ManagedBridgeSpec(managed bool, runtime string) bool {
	return managed && (runtime == "oci" || runtime == "python" || runtime == "quadlet" || runtime == "compose")
}

ghost
decreases
pure func NetworkSpec(hasProfile, hasNetwork, known, vlan bool, mode string, bridge, session, endpoints bool) NetworkFault {
	return (hasProfile && hasNetwork) ? NetworkBoth :
		(hasProfile && !known) ? NetworkUnknownProfile :
		(vlan && mode != "isolated") ? NetworkVLAN :
		(vlan && !bridge) ? NetworkVLANRuntime :
		(mode == "isolated" && session && endpoints) ? NetworkSessionEndpoints :
		(mode == "isolated" && !session && !bridge) ? NetworkIsolatedRuntime :
		NetworkOK
}
@*/

// ManagedBridge reports whether a service runs a managed OCI, Python,
// Quadlet or Compose workload, the only runtimes that get a bridged network.
//
// @ ensures res == ManagedBridgeSpec(managed, runtime)
// @ decreases
func ManagedBridge(managed bool, runtime string) (res bool) {
	return managed && (runtime == "oci" || runtime == "python" || runtime == "quadlet" || runtime == "compose")
}

// ProfileVLAN reports whether a network profile that selects a VLAN is
// isolated.
//
// @ ensures res == (!vlan || mode == "isolated")
// @ decreases
func ProfileVLAN(vlan bool, mode string) (res bool) { return !vlan || mode == "isolated" }

// Network checks a service's effective policy: it names a profile or carries
// its own network, never both, and the profile exists. A VLAN needs isolated
// networking on a managed bridged runtime. Isolated networking is for managed
// bridged runtimes, and an isolated session exposes no route or listener.
//
// @ ensures res == NetworkSpec(hasProfile, hasNetwork, known, vlan, mode, bridge, session, endpoints)
// @ ensures res == NetworkOK ==> !(hasProfile && hasNetwork) && (!hasProfile || known)
// @ ensures res == NetworkOK && vlan ==> mode == "isolated" && bridge
// @ ensures res == NetworkOK && mode == "isolated" && session ==> !endpoints
// @ ensures res == NetworkOK && mode == "isolated" && !session ==> bridge
// @ decreases
func Network(hasProfile, hasNetwork, known, vlan bool, mode string, bridge, session, endpoints bool) (res NetworkFault) {
	if hasProfile && hasNetwork {
		return NetworkBoth
	}
	if hasProfile && !known {
		return NetworkUnknownProfile
	}
	if vlan && mode != "isolated" {
		return NetworkVLAN
	}
	if vlan && !bridge {
		return NetworkVLANRuntime
	}
	if mode == "isolated" {
		if session {
			if endpoints {
				return NetworkSessionEndpoints
			}
		} else if !bridge {
			return NetworkIsolatedRuntime
		}
	}
	return NetworkOK
}
