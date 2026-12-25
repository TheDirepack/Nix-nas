package workloadrule

// PortClaim is a range of host ports one endpoint of a service occupies.
type PortClaim struct {
	Protocol    string
	First, Last int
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

// collide is apart from the loop in Overlap, because the prover can refute a
// wrong comparison only without the slice.
//
// @ ensures res == overlaps(a, b)
// @ decreases
func collide(a, b PortClaim) (res bool) {
	return a.Protocol == b.Protocol && a.First <= b.Last && b.First <= a.Last
}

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
		if collide(claims[i], c) {
			return i
		}
	}
	return -1
}
