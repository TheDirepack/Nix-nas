package firewallrule

// Block is the IPv4 prefix A.B.C.0/Bits.
type Block struct {
	A, B, C, Bits int
}

// Egress is what an application may reach through any port of the appliance.
// LocalRule, "accept" or "drop", covers LocalBlocks and comes before Target. It
// is empty where Target decides about those addresses as well.
type Egress struct {
	Target, LocalRule string
	// RefuseIPv6 drops all of IPv6. The devices of a home network have public
	// IPv6 addresses, so no list of prefixes tells them from the internet.
	RefuseIPv6 bool
}

/*@
// LocalSpec is every IPv4 address A.B.C.* that is not a public unicast address:
// the entries of the IANA special-purpose registry that are not globally
// reachable, the retired 6to4 relay prefix, multicast and the reserved class E.
ghost
decreases
pure func LocalSpec(a, b, c int) bool {
	return a == 0 || a == 10 || a == 127 || 224 <= a ||
		(a == 100 && 64 <= b && b <= 127) ||
		(a == 169 && b == 254) ||
		(a == 172 && 16 <= b && b <= 31) ||
		(a == 192 && b == 168) ||
		(a == 192 && b == 0 && (c == 0 || c == 2)) ||
		(a == 192 && b == 88 && c == 99) ||
		(a == 198 && (b == 18 || b == 19)) ||
		(a == 198 && b == 51 && c == 100) ||
		(a == 203 && b == 0 && c == 113)
}

ghost
decreases
pure func octet(n int) bool { return 0 <= n && n <= 255 }

ghost
decreases
pure func network(a, b, c int) int { return a*65536 + b*256 + c }

// size counts the A.B.C networks of a prefix. A length that LocalBlocks does
// not use covers nothing.
ghost
decreases
pure func size(bits int) int {
	return bits == 4 ? 1048576 : bits == 8 ? 65536 : bits == 10 ? 16384 : bits == 12 ? 4096 :
		bits == 15 ? 512 : bits == 16 ? 256 : bits == 24 ? 1 : 0
}

ghost
decreases
pure func covers(p Block, a, b, c int) bool {
	return network(p.A, p.B, p.C) <= network(a, b, c) && network(a, b, c) < network(p.A, p.B, p.C)+size(p.Bits)
}

ghost
requires 0 <= k && k < 15
decreases
pure func localAt(k int) Block {
	return k == 0 ? Block{0, 0, 0, 8} :
		k == 1 ? Block{10, 0, 0, 8} :
		k == 2 ? Block{100, 64, 0, 10} :
		k == 3 ? Block{127, 0, 0, 8} :
		k == 4 ? Block{169, 254, 0, 16} :
		k == 5 ? Block{172, 16, 0, 12} :
		k == 6 ? Block{192, 0, 0, 24} :
		k == 7 ? Block{192, 0, 2, 24} :
		k == 8 ? Block{192, 88, 99, 24} :
		k == 9 ? Block{192, 168, 0, 16} :
		k == 10 ? Block{198, 18, 0, 15} :
		k == 11 ? Block{198, 51, 100, 24} :
		k == 12 ? Block{203, 0, 113, 24} :
		k == 13 ? Block{224, 0, 0, 4} :
		Block{240, 0, 0, 4}
}

ghost
decreases
pure func coversLocal(a, b, c int) bool {
	return covers(localAt(0), a, b, c) || covers(localAt(1), a, b, c) || covers(localAt(2), a, b, c) ||
		covers(localAt(3), a, b, c) || covers(localAt(4), a, b, c) || covers(localAt(5), a, b, c) ||
		covers(localAt(6), a, b, c) || covers(localAt(7), a, b, c) || covers(localAt(8), a, b, c) ||
		covers(localAt(9), a, b, c) || covers(localAt(10), a, b, c) || covers(localAt(11), a, b, c) ||
		covers(localAt(12), a, b, c) || covers(localAt(13), a, b, c) || covers(localAt(14), a, b, c)
}

// LocalBlocksExact: the blocks cover the local addresses and no other one.
ghost
requires octet(a) && octet(b) && octet(c)
ensures coversLocal(a, b, c) == LocalSpec(a, b, c)
decreases
func LocalBlocksExact(a, b, c int) {}

// AdmitsSpec is what the firewall decides about an IPv4 address that no rule of
// the application itself lists.
ghost
decreases
pure func AdmitsSpec(e Egress, local bool) bool {
	return local && e.LocalRule != "" ? e.LocalRule == "accept" : e.Target == "ACCEPT"
}

ghost
decreases
pure func AdmitsIPv6Spec(e Egress) bool { return !e.RefuseIPv6 && e.Target == "ACCEPT" }
@*/

// LocalBlocks lists the prefixes of the IPv4 addresses that LocalSpec names.
//
// @ ensures acc(res) && len(res) == 15
// @ ensures res[0] == localAt(0) && res[1] == localAt(1) && res[2] == localAt(2)
// @ ensures res[3] == localAt(3) && res[4] == localAt(4) && res[5] == localAt(5)
// @ ensures res[6] == localAt(6) && res[7] == localAt(7) && res[8] == localAt(8)
// @ ensures res[9] == localAt(9) && res[10] == localAt(10) && res[11] == localAt(11)
// @ ensures res[12] == localAt(12) && res[13] == localAt(13) && res[14] == localAt(14)
// @ decreases
func LocalBlocks() (res []Block) {
	return []Block{
		{0, 0, 0, 8}, {10, 0, 0, 8}, {100, 64, 0, 10}, {127, 0, 0, 8}, {169, 254, 0, 16},
		{172, 16, 0, 12}, {192, 0, 0, 24}, {192, 0, 2, 24}, {192, 88, 99, 24}, {192, 168, 0, 16},
		{198, 18, 0, 15}, {198, 51, 100, 24}, {203, 0, 113, 24}, {224, 0, 0, 4}, {240, 0, 0, 4},
	}
}

// Reach turns the two switches of a network into rules: internet decides about
// public addresses alone, lan about local ones alone.
//
// @ ensures AdmitsSpec(res, false) == internet
// @ ensures AdmitsSpec(res, true) == lan
// @ ensures AdmitsIPv6Spec(res) == (internet && lan)
// @ ensures res.Target == "ACCEPT" || res.Target == "DROP"
// @ ensures res.LocalRule == "" || res.LocalRule == "accept" || res.LocalRule == "drop"
// @ decreases
func Reach(internet, lan bool) (res Egress) {
	res = Egress{Target: "DROP"}
	if internet {
		res.Target = "ACCEPT"
	}
	if internet && !lan {
		res.LocalRule, res.RefuseIPv6 = "drop", true
	}
	if lan && !internet {
		res.LocalRule = "accept"
	}
	return res
}
