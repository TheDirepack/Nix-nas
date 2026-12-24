package identityrule

const (
	dynamicAddress = "dynamic"
	tcpScheme      = "tcp://"
	quicScheme     = "quic://"
	localName      = "localhost"
)

/*@
ghost
decreases
pure func lowerSpec(c byte) bool { return 'a' <= c && c <= 'z' }

ghost
decreases
pure func nameSpec(c byte) bool { return lowerSpec(c) || digitSpec(c) || c == '.' || c == '-' }

ghost
decreases
pure func hexSpec(c byte) bool { return digitSpec(c) || ('a' <= c && c <= 'f') }

// octetValue is the number written in s[from:to].
ghost
requires 0 <= from && from < to && to <= len(s) && to - from <= 3
decreases
pure func octetValue(s string, from, to int) int {
	return to - from == 1 ? int(s[from]) - 48 :
		(to - from == 2 ? 10 * (int(s[from]) - 48) + int(s[from+1]) - 48 :
			100 * (int(s[from]) - 48) + 10 * (int(s[from+1]) - 48) + int(s[from+2]) - 48)
}

// octetSpec holds for a decimal number up to 255 without a leading zero.
ghost
requires 0 <= from && from <= to && to <= len(s)
decreases
pure func octetSpec(s string, from, to int) bool {
	return from < to && to - from <= 3 && digitSpec(s[from]) && (to - from > 1 ==> digitSpec(s[from+1]) && s[from] != '0') &&
		(to - from > 2 ==> digitSpec(s[from+2])) && octetValue(s, from, to) <= 255
}

// v4Spec holds for a dotted address with its dots at a, b and c that is not
// unspecified, loopback, link-local, multicast or reserved.
ghost
requires 0 <= from && to <= len(s)
decreases
pure func v4Spec(s string, from, to, a, b, c int) bool {
	return from < a && a + 1 < b && b + 1 < c && c + 1 < to && s[a] == '.' && s[b] == '.' && s[c] == '.' &&
		octetSpec(s, from, a) && octetSpec(s, a+1, b) && octetSpec(s, b+1, c) && octetSpec(s, c+1, to) &&
		1 <= octetValue(s, from, a) && octetValue(s, from, a) <= 223 && octetValue(s, from, a) != 127 &&
		!(octetValue(s, from, a) == 169 && octetValue(s, a+1, b) == 254)
}

// v6Spec holds when the first group is written out and lies in 2000::/3 or
// fc00::/7, which excludes loopback, link-local, multicast and mapped addresses.
ghost
requires 0 <= from && to <= len(s)
decreases
pure func v6Spec(s string, from, to int) bool {
	return from + 5 < to && (s[from] == '2' || s[from] == '3' || (s[from] == 'f' && (s[from+1] == 'c' || s[from+1] == 'd'))) &&
		hexSpec(s[from+1]) && hexSpec(s[from+2]) && hexSpec(s[from+3]) && s[from+4] == ':' &&
		forall i int :: { s[i] } from <= i && i < to ==> hexSpec(s[i]) || s[i] == ':'
}

// dnsSpec holds for a host name whose last label starts at label. That label
// starts with a letter, so no resolver can read the name as a number.
ghost
requires 0 <= from && to <= len(s)
decreases
pure func dnsSpec(s string, from, to, label int) bool {
	return from <= label && label < to && lowerSpec(s[label]) && (label == from || s[label-1] == '.') &&
		s[label:to] != localName && (forall i int :: { s[i] } from <= i && i < to ==> nameSpec(s[i])) &&
		forall i int :: { s[i] } label <= i && i < to ==> s[i] != '.'
}

ghost
decreases
pure func schemeSpec(s string) bool { return s == tcpScheme || s == quicScheme }

// portSpec holds when nothing, or ":" and decimal digits, follow at.
ghost
requires 0 <= at && at <= len(s)
decreases
pure func portSpec(s string, at int) bool {
	return at == len(s) || (s[at] == ':' && at+1 < len(s) && forall i int :: { s[i] } at < i && i < len(s) ==> digitSpec(s[i]))
}

// dialSpec holds when s is a TCP or QUIC URL whose host is exactly s[from:to]
// and that has nothing but an optional port after it.
ghost
decreases
pure func dialSpec(s string, from, to, a, b, c int) bool {
	return 0 < from && from < to && to <= len(s) &&
		((s[from-1] == '[' && schemeSpec(s[:from-1]) && to < len(s) && s[to] == ']' && portSpec(s, to+1) && v6Spec(s, from, to)) ||
		(schemeSpec(s[:from]) && portSpec(s, to) && (v4Spec(s, from, to, a, b, c) || dnsSpec(s, from, to, a))))
}
@*/

// @ ensures res == hexSpec(c)
// @ decreases
func isHex(c byte) (res bool) { return isDigit(c) || ('a' <= c && c <= 'f') }

// octet reads s[from:to] as one part of a dotted address.
//
// @ requires 0 <= from && from <= to && to <= len(s)
// @ ensures ok == octetSpec(s, from, to)
// @ ensures ok ==> value == octetValue(s, from, to)
// @ decreases
func octet(s string, from, to int) (value int, ok bool) {
	if from == to || to-from > 3 || !isDigit(s[from]) {
		return 0, false
	}
	value = int(s[from]) - '0'
	if to-from == 1 {
		return value, true
	}
	if s[from] == '0' || !isDigit(s[from+1]) {
		return 0, false
	}
	value = 10*value + int(s[from+1]) - '0'
	if to-from == 2 {
		return value, true
	}
	if !isDigit(s[from+2]) {
		return 0, false
	}
	value = 10*value + int(s[from+2]) - '0'
	return value, value <= 255
}

// indexFrom is the first position of c in s[from:to], or to.
//
// @ requires 0 <= from && from <= to && to <= len(s)
// @ ensures from <= res && res <= to && (res < to ==> s[res] == c)
// @ ensures forall i int :: { s[i] } from <= i && i < res ==> s[i] != c
// @ decreases
func indexFrom(s string, from, to int, c byte) (res int) {
	res = from
	// @ invariant from <= res && res <= to
	// @ invariant forall i int :: { s[i] } from <= i && i < res ==> s[i] != c
	// @ decreases to - res
	for res < to && s[res] != c {
		res++
	}
	return res
}

// routableV4 accepts a dotted address that can belong to another machine.
//
// @ requires 0 <= from && from <= to && to <= len(s)
// @ ensures ok ==> v4Spec(s, from, to, a, b, c)
// @ decreases
func routableV4(s string, from, to int) (ok bool /*@, ghost a int, ghost b int, ghost c int @*/) {
	first := indexFrom(s, from, to, '.')
	if first == to {
		return false /*@, 0, 0, 0 @*/
	}
	second := indexFrom(s, first+1, to, '.')
	if second == to {
		return false /*@, 0, 0, 0 @*/
	}
	third := indexFrom(s, second+1, to, '.')
	if third == to {
		return false /*@, 0, 0, 0 @*/
	}
	net, ok1 := octet(s, from, first)
	sub, ok2 := octet(s, first+1, second)
	_, ok3 := octet(s, second+1, third)
	_, ok4 := octet(s, third+1, to)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return false /*@, 0, 0, 0 @*/
	}
	if net == 0 || net == 127 || net > 223 {
		return false /*@, 0, 0, 0 @*/
	}
	if net == 169 && sub == 254 {
		return false /*@, 0, 0, 0 @*/
	}
	return true /*@, first, second, third @*/
}

// routableV6 accepts a global or unique local address.
//
// @ requires 0 <= from && from <= to && to <= len(s)
// @ ensures ok ==> v6Spec(s, from, to)
// @ decreases
func routableV6(s string, from, to int) (ok bool) {
	if to-from <= 5 || s[from+1] == ':' || s[from+2] == ':' || s[from+3] == ':' || s[from+4] != ':' {
		return false
	}
	if s[from] != '2' && s[from] != '3' && (s[from] != 'f' || (s[from+1] != 'c' && s[from+1] != 'd')) {
		return false
	}
	// @ invariant from <= i && i <= to
	// @ invariant forall j int :: { s[j] } from <= j && j < i ==> hexSpec(s[j]) || s[j] == ':'
	// @ decreases to - i
	for i := from; i < to; i++ {
		c := s[i]
		if !isHex(c) && c != ':' {
			return false
		}
	}
	return true
}

// remoteName accepts a host name that is neither numeric nor localhost.
//
// @ requires 0 <= from && from <= to && to <= len(s)
// @ ensures ok ==> dnsSpec(s, from, to, label)
// @ decreases
func remoteName(s string, from, to int) (ok bool /*@, ghost label int @*/) {
	start := from
	// @ invariant from <= i && i <= to && from <= start && start <= i
	// @ invariant start == from || s[start-1] == '.'
	// @ invariant forall j int :: { s[j] } from <= j && j < i ==> nameSpec(s[j])
	// @ invariant forall j int :: { s[j] } start <= j && j < i ==> s[j] != '.'
	// @ decreases to - i
	for i := from; i < to; i++ {
		c := s[i]
		if c == '.' {
			start = i + 1
		} else if !isDigit(c) && c != '-' && !('a' <= c && c <= 'z') {
			return false /*@, 0 @*/
		}
	}
	if start == to || !('a' <= s[start] && s[start] <= 'z') || s[start:to] == localName {
		return false /*@, 0 @*/
	}
	return true /*@, start @*/
}

// DialAddress accepts the addresses a user may give the appliance to connect
// to: "dynamic", or a lower-case tcp:// or quic:// URL with an optional port.
// Its host is never this machine, a link-local address or a numeric form that
// only a resolver would understand.
//
// @ ensures ok ==> s == dynamicAddress || dialSpec(s, from, to, a, b, c)
// @ decreases
func DialAddress(s string) (ok bool /*@, ghost from int, ghost to int, ghost a int, ghost b int, ghost c int @*/) {
	if s == dynamicAddress {
		return true /*@, 0, 0, 0, 0, 0 @*/
	}
	start := 0
	if len(s) > len(tcpScheme) && s[:len(tcpScheme)] == tcpScheme {
		start = len(tcpScheme)
	} else if len(s) > len(quicScheme) && s[:len(quicScheme)] == quicScheme {
		start = len(quicScheme)
	} else {
		return false /*@, 0, 0, 0, 0, 0 @*/
	}
	if s[start] == '[' {
		end := indexFrom(s, start+1, len(s), ']')
		if end == len(s) || !routableV6(s, start+1, end) || !optionalPort(s, end+1) {
			return false /*@, 0, 0, 0, 0, 0 @*/
		}
		return true /*@, start+1, end, 0, 0, 0 @*/
	}
	end := indexFrom(s, start, len(s), ':')
	if !optionalPort(s, end) {
		return false /*@, 0, 0, 0, 0, 0 @*/
	}
	numeric /*@, d1, d2, d3 @*/ := routableV4(s, start, end)
	if numeric {
		return true /*@, start, end, d1, d2, d3 @*/
	}
	named /*@, label @*/ := remoteName(s, start, end)
	return named /*@, start, end, label, 0, 0 @*/
}

// optionalPort accepts an empty rest or ":" and a port.
//
// @ requires 0 <= at && at <= len(s)
// @ ensures ok ==> portSpec(s, at)
// @ decreases
func optionalPort(s string, at int) (ok bool) {
	if at == len(s) {
		return true
	}
	if s[at] != ':' {
		return false
	}
	_, valid := decimalPort(s, at+1, len(s))
	return valid
}
