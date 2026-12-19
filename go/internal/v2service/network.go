package v2service

import "github.com/TheDirepack/Nix-nas/go/internal/firewallrule"

// ListenerFault is the first reason a listener is refused.
type ListenerFault int

const (
	ListenerOK ListenerFault = iota
	ListenerRange
	ListenerTargetPort
	ListenerReserved
)

/*@
ghost
decreases
pure func ListenerSpec(single bool, first, last int, hasTarget bool, protocol string) ListenerFault {
	return (!single && last < first) ? ListenerRange :
		(!single && hasTarget) ? ListenerTargetPort :
		firewallrule.ClaimsSpec(first, last, protocol) ? ListenerReserved :
		ListenerOK
}
@*/

// Listener checks a listener's exposed ports. A range ends at or after its
// start and is not remapped, and no port from first to last belongs to the
// management plane of the appliance zone on that protocol.
//
// @ ensures res == ListenerSpec(single, first, last, hasTarget, protocol)
// @ ensures res == ListenerOK ==> single || (first <= last && !hasTarget)
// @ ensures res == ListenerOK ==> forall p int :: { firewallrule.ManagementSpec(p, protocol) } first <= p && p <= last ==> !firewallrule.ManagementSpec(p, protocol)
// @ decreases
func Listener(single bool, first, last int, hasTarget bool, protocol string) (res ListenerFault) {
	if !single && last < first {
		return ListenerRange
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
	return managed && (runtime == "oci" || runtime == "quadlet" || runtime == "compose")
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

// ManagedBridge reports whether a service runs a managed OCI, Quadlet or
// Compose workload, the only runtimes that get a bridged network.
//
// @ ensures res == ManagedBridgeSpec(managed, runtime)
// @ decreases
func ManagedBridge(managed bool, runtime string) (res bool) {
	return managed && (runtime == "oci" || runtime == "quadlet" || runtime == "compose")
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
