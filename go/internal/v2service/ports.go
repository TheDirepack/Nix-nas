package v2service

// PortClaim is a range of host ports one endpoint of a service occupies.
type PortClaim struct {
	Protocol    string
	First, Last int
	Service     string
	Owner       string
}

/*@
ghost
decreases
pure func (c PortClaim) holds(protocol string, port int) bool {
	return c.Protocol == protocol && c.First <= port && port <= c.Last
}

// overlaps is sharing a port, stated without naming one.
ghost
decreases
pure func overlaps(a, b PortClaim) bool {
	return a.Protocol == b.Protocol && a.First <= b.Last && b.First <= a.Last
}

// Claims that do not overlap have no port in common.
ghost
requires a.First <= a.Last && b.First <= b.Last && !overlaps(a, b) && b.holds(protocol, port)
ensures !a.holds(protocol, port)
decreases
func apart(a, b PortClaim, protocol string, port int) {}
@*/

// Overlap returns the first claim that shares a port with c, or -1. A listener
// is admitted only without one, so no host port has two listeners.
//
// @ requires c.First <= c.Last
// @ requires acc(claims, 1/2) && forall j int :: { claims[j] } 0 <= j && j < len(claims) ==> claims[j].First <= claims[j].Last
// @ ensures acc(claims, 1/2) && -1 <= res && res < len(claims)
// @ ensures res >= 0 ==> overlaps(claims[res], c)
// @ ensures res < 0 ==> forall j int :: { claims[j] } 0 <= j && j < len(claims) ==> !overlaps(claims[j], c)
// @ decreases
func Overlap(claims []PortClaim, c PortClaim) (res int) {
	// @ invariant acc(claims, 1/2)
	// @ invariant 0 <= i && i <= len(claims)
	// @ invariant forall j int :: { claims[j] } 0 <= j && j < i ==> !overlaps(claims[j], c)
	// @ decreases len(claims) - i
	for i := 0; i < len(claims); i++ {
		if claims[i].Protocol == c.Protocol && claims[i].First <= c.Last && c.First <= claims[i].Last {
			return i
		}
	}
	return -1
}

// OtherOwner returns the first claim of a different service that holds the
// port, or -1. A container publishes its route port on the host loopback, so
// another service there would receive its requests.
//
// @ requires acc(claims, 1/2)
// @ ensures acc(claims, 1/2) && -1 <= res && res < len(claims)
// @ ensures res >= 0 ==> claims[res].holds(protocol, port) && claims[res].Service != service
// @ ensures res < 0 ==> forall j int :: { claims[j] } 0 <= j && j < len(claims) && claims[j].holds(protocol, port) ==> claims[j].Service == service
// @ decreases
func OtherOwner(claims []PortClaim, service, protocol string, port int) (res int) {
	// @ invariant acc(claims, 1/2)
	// @ invariant 0 <= i && i <= len(claims)
	// @ invariant forall j int :: { claims[j] } 0 <= j && j < i && claims[j].holds(protocol, port) ==> claims[j].Service == service
	// @ decreases len(claims) - i
	for i := 0; i < len(claims); i++ {
		c := claims[i]
		if c.Protocol == protocol && c.First <= port && port <= c.Last && c.Service != service {
			return i
		}
	}
	return -1
}
