package firewallrule

// LANClosed reports whether SSH and the administration pages are closed on the
// LAN. An administrator has kept the closure, and there is another network left
// to administer the NAS from. networks are the interfaces that have SSH.
//
// @ requires acc(networks, 1/2)
// @ ensures acc(networks, 1/2)
// @ ensures res == (kept && len(networks) > 0)
// @ decreases
func LANClosed(kept bool, networks []string) (res bool) { return kept && len(networks) > 0 }

// Login is a login session as logind describes it. Device is the interface that
// leads back to its remote address, and Start the monotonic time of its start.
type Login struct {
	Service string
	Remote  bool
	Device  string
	Start   uint64
}

// ProvesOtherWay reports whether a login shows that SSH works without the LAN:
// it came over another network, and only after the LAN was closed at closed.
//
// @ requires acc(networks, 1/2)
// @ ensures acc(networks, 1/2)
// @ ensures res ==> l.Service == "sshd" && l.Remote && 0 < closed && closed < l.Start
// @ ensures res ==> exists k int :: { networks[k] } 0 <= k && k < len(networks) && networks[k] == l.Device
// @ decreases
func ProvesOtherWay(l Login, closed uint64, networks []string) (res bool) {
	return l.Service == "sshd" && l.Remote && 0 < closed && closed < l.Start && knownZone(networks, l.Device)
}
