// +gobra

package inputrule

/*@
ghost
decreases
pure func CDISpec(s string, slash, equals int) bool {
	return 0 < slash && slash < equals && equals < len(s) && s[slash] == '/' && s[equals] == '=' &&
		WordInSpec(s, 0, slash, Alnum, FileBytes) && WordInSpec(s, slash+1, equals, Alnum, FileBytes) &&
		WordInSpec(s, equals+1, len(s), Alnum, NameBytes)
}

ghost
decreases
pure func absent(s string, b byte, from, to int) bool {
	return forall i int :: { s[i] } 0 <= from && from <= i && i < to && i < len(s) ==> s[i] != b
}
@*/

// @ requires 0 <= from && from <= len(s)
// @ ensures from <= res && res <= len(s) && absent(s, b, from, res)
// @ ensures res < len(s) ==> s[res] == b
// @ decreases
func indexFrom(s string, b byte, from int) (res int) {
	// @ invariant from <= i && i <= len(s) && absent(s, b, from, i)
	// @ decreases len(s) - i
	for i := from; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return len(s)
}

// CDI splits a fully qualified Container Device Interface name,
// vendor/class=device. None of the parts can hold a separator, so the split
// is the only one.
//
// @ ensures ok ==> CDISpec(s, slash, equals) && absent(s, '/', 0, slash) && absent(s, '=', slash+1, equals)
// @ ensures !ok ==> slash == 0 && equals == 0
// @ decreases
func CDI(s string) (slash, equals int, ok bool) {
	slash = indexFrom(s, '/', 0)
	if slash == len(s) {
		return 0, 0, false
	}
	equals = indexFrom(s, '=', slash+1)
	if equals == len(s) || !wordIn(s, 0, slash, Alnum, FileBytes) || !wordIn(s, slash+1, equals, Alnum, FileBytes) ||
		!wordIn(s, equals+1, len(s), Alnum, NameBytes) {
		return 0, 0, false
	}
	return slash, equals, true
}
