package firewallrule

import "errors"

// LANID and the IDs from 2 to MaxNetworkID number the networks of the
// appliance. firewalld marks the packets of a network with its ID.
const (
	LANID        = 1
	MaxNetworkID = 15
)

// Network is a network beside the LAN, such as a VPN. SSH and Console are the
// parts of the management plane that its administrator opened there.
type Network struct {
	Zone    string `json:"zone"`
	ID      int    `json:"id"`
	SSH     bool   `json:"ssh,omitempty"`
	Console bool   `json:"console,omitempty"`
}

/*@
ghost
decreases
pure func networkIDSpec(id int) bool { return LANID < id && id <= MaxNetworkID }

ghost
decreases
pure func sshPort() Port { return Port{22, 22, "tcp"} }

ghost
decreases
pure func webPort() Port { return Port{443, 443, "tcp"} }

ghost
decreases
pure func doorPort(id int) Port { return Port{1000 + id, 1000 + id, "tcp"} }
@*/

// Door is the TCP port on which Caddy serves the network with this ID. The
// firewall leads port 443 of that network there, so Caddy knows from the port
// alone, and not from an address, where a request comes from. It is below 1024,
// so no unprivileged process can take it while Caddy is stopped.
//
// @ ensures doorPort(id) == Port{res, res, "tcp"}
// @ ensures networkIDSpec(id) ==> !ClaimsSpec(res, res, "tcp") && res < 1024
// @ decreases
func Door(id int) (res int) { return 1000 + id }

// SignInDoor is the port after the doors of the networks. Caddy serves there only
// what an application needs from Authentik.
//
// @ ensures doorPort(MaxNetworkID+1) == Port{res, res, "tcp"}
// @ ensures !ClaimsSpec(res, res, "tcp") && res < 1024
// @ decreases
func SignInDoor() (res int) { return 1000 + MaxNetworkID + 1 }

// AdmitSignIn checks the policy of the network on which containers reach
// Authentik, whose zone is zone: it leads one port to the door of the sign-in and opens
// nothing else.
//
// @ requires acc(forwards, 1/2) && acc(toHost, 1/2)
// @ ensures acc(forwards, 1/2) && acc(toHost, 1/2)
// @ ensures err == nil ==> p.Target == "DROP" && p.Priority > AdminPriority && p.Egress == HostZone && p.Ingress == zone && V2ZoneSpec(zone)
// @ ensures err == nil ==> len(forwards) == 1 && forwards[0].First == forwards[0].Last && forwards[0].Protocol == "tcp"
// @ ensures err == nil ==> len(toHost) == 1 && toHost[0] == doorPort(MaxNetworkID+1)
// @ decreases
func AdmitSignIn(p Policy, zone string, forwards, toHost []Port) (err error) {
	if p.Target != "DROP" || p.Priority <= AdminPriority || p.Egress != HostZone || p.Ingress != zone || !V2Zone(zone) {
		return errors.New("the policy of the sign-in must drop what it does not list on its way into the host")
	}
	door := SignInDoor()
	if len(forwards) != 1 || forwards[0].First != forwards[0].Last || forwards[0].Protocol != "tcp" ||
		len(toHost) != 1 || toHost[0] != (Port{door, door, "tcp"}) {
		return errors.New("the policy of the sign-in must lead one port to the door of the sign-in")
	}
	return nil
}

// ValidNetwork reports whether a network has an ID and a zone of its own.
//
// @ ensures res ==> networkIDSpec(n.ID)
// @ ensures res ==> n.Zone != "" && n.Zone != HostZone && n.Zone != "ANY" && n.Zone != lan && !V2ZoneSpec(n.Zone)
// @ decreases
func ValidNetwork(n Network, lan string) (res bool) {
	return LANID < n.ID && n.ID <= MaxNetworkID &&
		n.Zone != "" && n.Zone != HostZone && n.Zone != "ANY" && n.Zone != lan && !V2Zone(n.Zone)
}

// AdmitNetwork checks the policy of one network into the host. It opens SSH only
// where the network allows it, and leads port 443 to the door of this network.
// No other port of the management plane is open there. toHost lists the ports
// and then the targets of forwards.
//
// @ requires acc(ports, 1/2) && acc(forwards, 1/2) && acc(toHost, 1/2)
// @ ensures acc(ports, 1/2) && acc(forwards, 1/2) && acc(toHost, 1/2)
// @ ensures err == nil ==> p.Target == AdminTarget && p.Priority == AdminPriority && p.Egress == HostZone
// @ ensures err == nil ==> p.Ingress == n.Zone && richRules == 0
// @ ensures err == nil ==> len(ports) <= 1 && len(forwards) <= 1 && len(toHost) == len(ports)+len(forwards)
// @ ensures err == nil && len(ports) == 1 ==> n.SSH && ports[0] == sshPort() && toHost[0] == sshPort()
// @ ensures err == nil && len(forwards) == 1 ==> forwards[0] == webPort() && toHost[len(ports)] == doorPort(n.ID)
// @ decreases
func AdmitNetwork(p Policy, n Network, ports, forwards, toHost []Port, richRules int) (err error) {
	if p.Target != AdminTarget || p.Priority != AdminPriority || p.Egress != HostZone || p.Ingress != n.Zone || richRules != 0 {
		return errors.New("the policy of a network must continue at the highest precedence from its zone into the host")
	}
	if len(ports) > 1 || len(forwards) > 1 || len(toHost) != len(ports)+len(forwards) {
		return errors.New("the policy of a network opens more than SSH and the web interface")
	}
	if len(ports) == 1 && (!n.SSH || ports[0] != (Port{22, 22, "tcp"}) || toHost[0] != (Port{22, 22, "tcp"})) {
		return errors.New("the policy of a network opens a management port that its settings do not allow")
	}
	door := Door(n.ID)
	if len(forwards) == 1 && (forwards[0] != (Port{443, 443, "tcp"}) || toHost[len(ports)] != (Port{door, door, "tcp"})) {
		return errors.New("the policy of a network must lead port 443 to the door of that network")
	}
	return nil
}

// knownZone reports whether zone is one of zones.
//
// @ requires acc(zones, 1/2)
// @ ensures acc(zones, 1/2)
// @ ensures res ==> exists k int :: { zones[k] } 0 <= k && k < len(zones) && zones[k] == zone
// @ decreases
func knownZone(zones []string, zone string) (res bool) {
	// @ invariant 0 <= k && k <= len(zones)
	// @ invariant acc(zones, 1/2)
	// @ decreases len(zones) - k
	for k := 0; k < len(zones); k++ {
		if zones[k] == zone {
			return true
		}
	}
	return false
}
