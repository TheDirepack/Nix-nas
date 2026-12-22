// +gobra

package inputrule

/*@
// RunSpec holds when s[from:to] uses only bytes of c.
ghost
decreases
pure func RunSpec(s string, from, to int, c Class) bool {
	return 0 <= from && from <= to && to <= len(s) &&
		forall i int :: { s[i] } from <= i && i < to ==> In(c, s[i])
}

// WordInSpec holds when s[from:to] is one byte of first followed by bytes of rest.
ghost
decreases
pure func WordInSpec(s string, from, to int, first, rest Class) bool {
	return 0 <= from && from < to && to <= len(s) && In(first, s[from]) && RunSpec(s, from+1, to, rest)
}

ghost
decreases
pure func WordSpec(s string, first, rest Class, limit int) bool {
	return len(s) <= limit && WordInSpec(s, 0, len(s), first, rest)
}

ghost
decreases
pure func ExactSpec(s string, c Class, n int) bool { return len(s) == n && RunSpec(s, 0, len(s), c) }

// UUIDSpec is the 8-4-4-4-12 grouping with digits of c.
ghost
decreases
pure func UUIDSpec(s string, c Class) bool {
	return len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' &&
		RunSpec(s, 0, 8, c) && RunSpec(s, 9, 13, c) && RunSpec(s, 14, 18, c) && RunSpec(s, 19, 23, c) && RunSpec(s, 24, 36, c)
}

ghost
decreases
pure func BetweenSpec(s, prefix, suffix, middle string) bool {
	return len(s) == len(prefix)+len(middle)+len(suffix) && 0 < len(middle) &&
		s[:len(prefix)] == prefix && s[len(prefix):len(s)-len(suffix)] == middle && s[len(s)-len(suffix):] == suffix
}
@*/

// @ requires 0 <= from && from <= to && to <= len(s)
// @ ensures res == RunSpec(s, from, to, c)
// @ decreases
func run(s string, from, to int, c Class) (res bool) {
	// @ invariant from <= i && i <= to && to <= len(s)
	// @ invariant forall j int :: { s[j] } from <= j && j < i ==> In(c, s[j])
	// @ decreases to - i
	for i := from; i < to; i++ {
		if !member(c, s[i]) {
			return false
		}
	}
	return true
}

// @ requires 0 <= from && from <= to && to <= len(s)
// @ ensures res == WordInSpec(s, from, to, first, rest)
// @ decreases
func wordIn(s string, from, to int, first, rest Class) (res bool) {
	return from < to && member(first, s[from]) && run(s, from+1, to, rest)
}

// Word accepts 1 to limit bytes, the first of class first and the others of
// class rest.
//
// @ ensures res == WordSpec(s, first, rest, limit)
// @ decreases
func Word(s string, first, rest Class, limit int) (res bool) {
	return len(s) <= limit && wordIn(s, 0, len(s), first, rest)
}

// Exact accepts exactly n bytes of class c.
//
// @ ensures res == ExactSpec(s, c, n)
// @ decreases
func Exact(s string, c Class, n int) (res bool) { return len(s) == n && run(s, 0, len(s), c) }

// Revision accepts a full Git object name: 40 or 64 lowercase hex digits.
//
// @ ensures res == (ExactSpec(s, LowerHex, 40) || ExactSpec(s, LowerHex, 64))
// @ decreases
func Revision(s string) (res bool) { return Exact(s, LowerHex, 40) || Exact(s, LowerHex, 64) }

// UUID accepts the 8-4-4-4-12 form with digits of class c.
//
// @ ensures res == UUIDSpec(s, c)
// @ decreases
func UUID(s string, c Class) (res bool) {
	return len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' &&
		run(s, 0, 8, c) && run(s, 9, 13, c) && run(s, 14, 18, c) && run(s, 19, 23, c) && run(s, 24, 36, c)
}

// Between returns the nonempty text between a fixed prefix and suffix. Joining
// the three gives s back, so a name has one reading.
//
// @ ensures ok ==> BetweenSpec(s, prefix, suffix, middle)
// @ ensures !ok ==> middle == "" && !(len(prefix)+len(suffix) < len(s) && s[:len(prefix)] == prefix && s[len(s)-len(suffix):] == suffix)
// @ decreases
func Between(s, prefix, suffix string) (middle string, ok bool) {
	if len(s) <= len(prefix)+len(suffix) || s[:len(prefix)] != prefix || s[len(s)-len(suffix):] != suffix {
		return "", false
	}
	return s[len(prefix) : len(s)-len(suffix)], true
}

// HexTail accepts prefix followed by exactly n lowercase hex digits.
//
// @ requires 0 <= n
// @ ensures res == (len(s) == len(prefix)+n && s[:len(prefix)] == prefix && RunSpec(s, len(prefix), len(s), LowerHex))
// @ decreases
func HexTail(s, prefix string, n int) (res bool) {
	return len(s) == len(prefix)+n && s[:len(prefix)] == prefix && run(s, len(prefix), len(s), LowerHex)
}
