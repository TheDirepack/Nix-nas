// +gobra

package inputrule

/*@
// dollars is the number of "$" that end directly before i.
ghost
requires 0 <= i && i <= len(s)
ensures 0 <= res && res <= i
decreases i
pure func dollars(s string, i int) (res int) { return i > 0 && s[i-1] == '$' ? 1 + dollars(s, i-1) : 0 }

// substitutedAt holds when Compose reads the "$" before i as the start of a
// substitution: "$$" is a literal dollar, so an odd run leaves one over.
ghost
requires 0 <= i && i <= len(s)
decreases
pure func substitutedAt(s string, i int) bool {
	return i < len(s) && (s[i] == '{' || In(LettersUnder, s[i])) && dollars(s, i)%2 == 1
}
@*/

// Substitutes reports whether Compose would replace part of s with a variable
// of the environment it runs in.
//
// @ ensures res == exists i int :: { substitutedAt(s, i) } 0 <= i && i < len(s) && substitutedAt(s, i)
// @ decreases
func Substitutes(s string) (res bool) {
	odd := false
	// @ invariant 0 <= i && i <= len(s) && odd == (dollars(s, i)%2 == 1)
	// @ invariant forall j int :: { substitutedAt(s, j) } 0 <= j && j < i ==> !substitutedAt(s, j)
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if (s[i] == '{' || member(LettersUnder, s[i])) && odd {
			// @ assert substitutedAt(s, i)
			return true
		}
		if s[i] == '$' {
			odd = !odd
		} else {
			odd = false
		}
	}
	return false
}
