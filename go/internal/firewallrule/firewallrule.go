// Package firewallrule decides which firewalld policies may reach the host.
// The appliance zone owns a fixed management plane; a projected manifest must
// keep it reachable from the LAN ahead of every application policy and may
// never redirect one of its ports. Every function is pure over its inputs and
// verified with Gobra; firewalld builds and applies the manifest.
package firewallrule

import "errors"

// AdminPriority is the firewalld priority of the management policy. Lower
// priorities are evaluated first, so every other policy must be greater.
const AdminPriority = -300

// AdminTarget lets traffic the management policy does not accept fall through
// to the next policy instead of ending evaluation.
const AdminTarget = "CONTINUE"

// HostZone is firewalld's symbolic zone for the appliance itself.
const HostZone = "HOST"

const maxPort = 65535

// Port is an inclusive port range on one protocol, as firewalld writes
// "first-last/protocol". A single port has First == Last.
type Port struct {
	First, Last int
	Protocol    string
}

// Policy is the part of a projected firewalld policy the guard inspects.
type Policy struct {
	Name, Target, Ingress, Egress string
	Priority                      int
}

/*@
ghost
decreases
pure func protocolSpec(p string) bool { return p == "tcp" || p == "udp" }

ghost
decreases
pure func inRange(first, last, port int) bool { return first <= port && port <= last }

// ManagementSpec is the zone-owned set: ssh, http and https over TCP, HTTP/3
// over UDP 443, and mDNS.
ghost
decreases
pure func ManagementSpec(port int, protocol string) bool {
	return (protocol == "tcp" && (port == 22 || port == 80 || port == 443)) ||
		(protocol == "udp" && (port == 443 || port == 5353))
}

ghost
decreases
pure func ClaimsSpec(first, last int, protocol string) bool {
	return (protocol == "tcp" && (inRange(first, last, 22) || inRange(first, last, 80) || inRange(first, last, 443))) ||
		(protocol == "udp" && (inRange(first, last, 443) || inRange(first, last, 5353)))
}

ghost
decreases
pure func claimsPort(p Port) bool { return ClaimsSpec(p.First, p.Last, p.Protocol) }

// SensitiveSpec is the part of the management set that is not the
// authenticated web front door: ssh and mDNS.
ghost
decreases
pure func SensitiveSpec(first, last int, protocol string) bool {
	return (protocol == "tcp" && inRange(first, last, 22)) || (protocol == "udp" && inRange(first, last, 5353))
}

ghost
decreases
pure func sensitivePort(p Port) bool { return SensitiveSpec(p.First, p.Last, p.Protocol) }

// hostSafe is what a non-management policy may open toward the host: nothing
// of the management set from a LAN ingress, and neither ssh nor mDNS from an
// isolated V2 zone, which may still reach Caddy on the web ports.
ghost
decreases
pure func hostSafe(ingress string, p Port) bool {
	return V2ZoneSpec(ingress) ? !sensitivePort(p) : !claimsPort(p)
}

ghost
requires 0 <= k && k < 5
decreases
pure func managementAt(k int) Port {
	return k == 0 ? Port{22, 22, "tcp"} :
		k == 1 ? Port{80, 80, "tcp"} :
		k == 2 ? Port{443, 443, "tcp"} :
		k == 3 ? Port{443, 443, "udp"} :
		Port{5353, 5353, "udp"}
}

ghost
decreases
pure func validSpec(p Port) bool {
	return 1 <= p.First && p.First <= p.Last && p.Last <= maxPort && protocolSpec(p.Protocol)
}

ghost
decreases
pure func digitSpec(c byte) bool { return '0' <= c && c <= '9' }

@*/

// Management reports whether one port belongs to the appliance zone.
//
// @ ensures res == ManagementSpec(port, protocol)
// @ decreases
func Management(port int, protocol string) (res bool) {
	if protocol == "tcp" {
		return port == 22 || port == 80 || port == 443
	}
	if protocol == "udp" {
		return port == 443 || port == 5353
	}
	return false
}

// ClaimsSensitive reports whether first..last on protocol includes ssh or mDNS.
//
// @ ensures res == SensitiveSpec(first, last, protocol)
// @ decreases
func ClaimsSensitive(first, last int, protocol string) (res bool) {
	return (protocol == "tcp" && first <= 22 && 22 <= last) || (protocol == "udp" && first <= 5353 && 5353 <= last)
}

// ClaimsManagement reports whether the inclusive range first..last on protocol
// includes any port the appliance zone owns.
//
// @ ensures res == ClaimsSpec(first, last, protocol)
// @ decreases
func ClaimsManagement(first, last int, protocol string) (res bool) {
	if protocol == "tcp" {
		return (first <= 22 && 22 <= last) || (first <= 80 && 80 <= last) || (first <= 443 && 443 <= last)
	}
	if protocol == "udp" {
		return (first <= 443 && 443 <= last) || (first <= 5353 && 5353 <= last)
	}
	return false
}

// ManagementPorts lists the zone-owned ports in the order the management
// policy declares them.
//
// @ ensures acc(res) && len(res) == 5
// @ ensures forall k int :: { res[k] } 0 <= k && k < 5 ==> res[k] == managementAt(k)
// @ decreases
func ManagementPorts() (res []Port) {
	return []Port{{22, 22, "tcp"}, {80, 80, "tcp"}, {443, 443, "tcp"}, {443, 443, "udp"}, {5353, 5353, "udp"}}
}

// ParsePort reads firewalld's "N" or "N-M" port syntax in canonical decimal:
// no sign, no leading zero, each end in 1..65535 and the range not reversed.
//
// @ ensures err == nil ==> validSpec(res) && res.Protocol == protocol
// @ decreases
func ParsePort(raw, protocol string) (res Port, err error) {
	if protocol != "tcp" && protocol != "udp" {
		return Port{}, errors.New("firewall port protocol must be tcp or udp")
	}
	first, rest, ok := parseNumber(raw, 0)
	if !ok {
		return Port{}, errors.New("invalid firewall port")
	}
	last := first
	if rest < len(raw) {
		if raw[rest] != '-' {
			return Port{}, errors.New("invalid firewall port")
		}
		end, next, ok2 := parseNumber(raw, rest+1)
		if !ok2 || next != len(raw) {
			return Port{}, errors.New("invalid firewall port")
		}
		last = end
	}
	if last < first {
		return Port{}, errors.New("firewall port range is reversed")
	}
	return Port{first, last, protocol}, nil
}

// parseNumber reads one canonical decimal in 1..65535 starting at raw[at].
//
// @ requires 0 <= at && at <= len(raw)
// @ ensures ok ==> 1 <= value && value <= maxPort && at < next && next <= len(raw)
// @ ensures ok && next < len(raw) ==> !digitSpec(raw[next])
// @ decreases
func parseNumber(raw string, at int) (value int, next int, ok bool) {
	if at >= len(raw) || raw[at] < '1' || raw[at] > '9' {
		return 0, at, false
	}
	next = at
	// @ invariant at <= next && next <= len(raw)
	// @ invariant 0 <= value && value <= maxPort
	// @ invariant next > at ==> 1 <= value
	// @ decreases len(raw) - next
	for next < len(raw) && '0' <= raw[next] && raw[next] <= '9' {
		value = value*10 + int(raw[next]-'0')
		if value > maxPort {
			return 0, at, false
		}
		next++
	}
	return value, next, true
}

// AdmitAdmin checks the management policy: it must let the five owned ports
// through from the configured LAN zone to the host ahead of every other
// policy, redirect nothing, carry no rich rules, and declare nothing else.
//
// @ requires acc(ports, 1/2) && acc(forwards, 1/2)
// @ ensures acc(ports, 1/2) && acc(forwards, 1/2)
// @ ensures err == nil ==> p.Target == AdminTarget && p.Priority == AdminPriority && p.Egress == HostZone
// @ ensures err == nil ==> p.Ingress == lan && lan != "" && lan != HostZone
// @ ensures err == nil ==> len(forwards) == 0 && richRules == 0 && len(ports) == 5
// @ ensures err == nil ==> ports[0] == managementAt(0) && ports[1] == managementAt(1) && ports[2] == managementAt(2)
// @ ensures err == nil ==> ports[3] == managementAt(3) && ports[4] == managementAt(4)
// @ decreases
func AdmitAdmin(p Policy, lan string, ports []Port, forwards []Port, richRules int) (err error) {
	if p.Target != AdminTarget || p.Priority != AdminPriority || p.Egress != HostZone {
		return errors.New("management policy must continue at the highest precedence into the host")
	}
	if lan == "" || lan == HostZone || p.Ingress != lan {
		return errors.New("management policy ingress must be the configured LAN zone")
	}
	if len(forwards) != 0 || richRules != 0 {
		return errors.New("management policy must not forward ports or carry rich rules")
	}
	if len(ports) != 5 ||
		ports[0] != (Port{22, 22, "tcp"}) ||
		ports[1] != (Port{80, 80, "tcp"}) ||
		ports[2] != (Port{443, 443, "tcp"}) ||
		ports[3] != (Port{443, 443, "udp"}) ||
		ports[4] != (Port{5353, 5353, "udp"}) {
		return errors.New("management policy must accept exactly the appliance ports")
	}
	return nil
}

// AdmitOther checks every policy but the management one: it must be
// evaluated after the management policy and must not redirect an appliance
// port. A policy into the host must come from the zone of a network of the
// appliance unless its ingress is a V2 zone. What it opens toward the host (ordinary ports,
// forward targets, rich-rule ports) must be hostSafe: an isolated workload
// may reach Caddy for single sign-on, never ssh or mDNS.
//
// @ requires acc(zones, 1/2) && acc(forwards, 1/2) && acc(toHost, 1/2)
// @ ensures acc(zones, 1/2) && acc(forwards, 1/2) && acc(toHost, 1/2)
// @ ensures err == nil ==> p.Priority > AdminPriority
// @ ensures err == nil ==> forall k int :: { forwards[k] } 0 <= k && k < len(forwards) ==> !claimsPort(forwards[k])
// @ ensures err == nil && p.Egress == HostZone && !V2ZoneSpec(p.Ingress) ==> exists k int :: { zones[k] } 0 <= k && k < len(zones) && zones[k] == p.Ingress
// @ ensures err == nil && p.Egress == HostZone ==> forall k int :: { toHost[k] } 0 <= k && k < len(toHost) ==> hostSafe(p.Ingress, toHost[k])
// @ decreases
func AdmitOther(zones []string, p Policy, forwards []Port, toHost []Port) (err error) {
	if p.Priority <= AdminPriority {
		return errors.New("policy would be evaluated before the management policy")
	}
	if p.Egress == HostZone && !V2Zone(p.Ingress) && !knownZone(zones, p.Ingress) {
		return errors.New("host policy ingress is not the zone of a network of the appliance")
	}
	// @ invariant 0 <= k && k <= len(forwards)
	// @ invariant acc(forwards, 1/2)
	// @ invariant forall j int :: { forwards[j] } 0 <= j && j < k ==> !claimsPort(forwards[j])
	// @ decreases len(forwards) - k
	for k := 0; k < len(forwards); k++ {
		f := forwards[k]
		if ClaimsManagement(f.First, f.Last, f.Protocol) {
			return errors.New("policy redirects an appliance management port")
		}
		// @ assert !claimsPort(forwards[k])
	}
	if p.Egress != HostZone {
		return nil
	}
	isolated := V2Zone(p.Ingress)
	// @ invariant 0 <= k && k <= len(toHost)
	// @ invariant acc(toHost, 1/2)
	// @ invariant isolated == V2ZoneSpec(p.Ingress)
	// @ invariant forall j int :: { toHost[j] } 0 <= j && j < k ==> hostSafe(p.Ingress, toHost[j])
	// @ decreases len(toHost) - k
	for k := 0; k < len(toHost); k++ {
		t := toHost[k]
		if isolated && ClaimsSensitive(t.First, t.Last, t.Protocol) {
			return errors.New("an isolated workload cannot reach ssh or mDNS on the host")
		}
		if !isolated && ClaimsManagement(t.First, t.Last, t.Protocol) {
			return errors.New("policy opens an appliance management port to the host")
		}
		// @ assert hostSafe(p.Ingress, toHost[k])
	}
	return nil
}

/*@
ghost
decreases
pure func V2ZoneSpec(zone string) bool {
	return len(zone) > 4 && zone[0] == 'n' && zone[1] == 'v' && zone[2] == '2' && zone[3] == 'z'
}
@*/

// V2Zone reports a zone the V2 projection owns for an isolated service.
//
// @ ensures res == V2ZoneSpec(zone)
// @ decreases
func V2Zone(zone string) (res bool) {
	return len(zone) > 4 && zone[0] == 'n' && zone[1] == 'v' && zone[2] == '2' && zone[3] == 'z'
}
