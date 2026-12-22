// +gobra

package inputrule

/*@
// gap holds for every byte that cannot be part of a key. It is wider than
// any parser's idea of white space, so no spelling of a key escapes a match.
ghost
decreases
pure func gap(b byte) bool { return b <= 0x20 || b >= 0x7f }

ghost
requires 0 <= i && i <= len(s)
ensures i <= res && res <= len(s)
decreases len(s) - i
pure func gapEnd(s string, i int) (res int) { return i < len(s) && gap(s[i]) ? gapEnd(s, i+1) : i }

ghost
decreases
pure func lowered(b byte) byte { return 'A' <= b && b <= 'Z' ? b + 32 : b }

// wordAt holds when s continues at i with word in any letter case.
ghost
decreases
pure func wordAt(s string, i int, word string) bool {
	return 0 <= i && i+len(word) <= len(s) &&
		forall k int :: { word[k] } 0 <= k && k < len(word) ==> lowered(s[i+k]) == lowered(word[k])
}

ghost
decreases
pure func lineStart(s string, i int) bool { return 0 <= i && i <= len(s) && (i == 0 || s[i-1] == '\n') }

ghost
requires 0 <= i && i <= len(s)
decreases
pure func equalsAfter(s string, i int) bool { return gapEnd(s, i) < len(s) && s[gapEnd(s, i)] == '=' }

// keyAt holds when the line at i assigns key, or with open set a key that
// starts with it.
ghost
requires 0 <= i && i <= len(s)
decreases
pure func keyAt(s string, i int, key string, open bool) bool {
	return let at := gapEnd(s, i) in wordAt(s, at, key) &&
		equalsAfter(s, open ? skip(s, at+len(key), AlnumUnder, false) : at+len(key))
}

ghost
requires 0 <= i && i <= len(s)
decreases
pure func sectionAt(s string, i int, name string) bool {
	return let at := gapEnd(s, i) in at < len(s) && s[at] == '[' && wordAt(s, at+1, name) &&
		at+1+len(name) < len(s) && s[at+1+len(name)] == ']'
}

// AssignsSpec holds when some line of s assigns the key.
ghost
decreases
pure func AssignsSpec(s, key string, open bool) bool {
	return exists i int :: { lineStart(s, i) } 0 <= i && i <= len(s) && lineStart(s, i) && keyAt(s, i, key, open)
}

ghost
decreases
pure func SectionSpec(s, name string) bool {
	return exists i int :: { lineStart(s, i) } 0 <= i && i <= len(s) && lineStart(s, i) && sectionAt(s, i, name)
}
@*/

// @ requires 0 <= i && i <= len(s)
// @ ensures res == gapEnd(s, i) && i <= res && res <= len(s)
// @ decreases
func skipGap(s string, i int) (res int) {
	// @ invariant i <= n && n <= len(s) && gapEnd(s, i) == gapEnd(s, n)
	// @ decreases len(s) - n
	for n := i; n < len(s); n++ {
		if s[n] > 0x20 && s[n] < 0x7f {
			return n
		}
	}
	return len(s)
}

// @ ensures res == lowered(b)
// @ decreases
func lower(b byte) (res byte) {
	if 'A' <= b && b <= 'Z' {
		return b + 32
	}
	return b
}

// @ requires 0 <= i
// @ ensures res == wordAt(s, i, word)
// @ decreases
func matches(s string, i int, word string) (res bool) {
	if i+len(word) > len(s) {
		return false
	}
	// @ invariant 0 <= k && k <= len(word) && 0 <= i && i+len(word) <= len(s)
	// @ invariant forall j int :: { word[j] } 0 <= j && j < k ==> lowered(s[i+j]) == lowered(word[j])
	// @ decreases len(word) - k
	for k := 0; k < len(word); k++ {
		if lower(s[i+k]) != lower(word[k]) {
			return false
		}
	}
	return true
}

// @ requires 0 <= i && i <= len(s)
// @ ensures res == keyAt(s, i, key, open)
// @ decreases
func assignsAt(s string, i int, key string, open bool) (res bool) {
	at := skipGap(s, i)
	if !matches(s, at, key) {
		return false
	}
	end := at + len(key)
	if open {
		end = runEnd(s, end, AlnumUnder, false)
	}
	end = skipGap(s, end)
	return end < len(s) && s[end] == '='
}

// Assigns reports whether a line of an ini-style document assigns key, in any
// letter case and with any blanks around it. With open set, every key that
// starts with key counts. A continuation line is checked like any other.
//
// @ ensures res == AssignsSpec(s, key, open)
// @ decreases
func Assigns(s, key string, open bool) (res bool) {
	// @ invariant 0 <= i && i <= len(s)+1
	// @ invariant forall j int :: { lineStart(s, j) } 0 <= j && j < i && j <= len(s) && lineStart(s, j) ==> !keyAt(s, j, key, open)
	// @ decreases len(s) + 1 - i
	for i := 0; i <= len(s); i++ {
		if (i == 0 || s[i-1] == '\n') && assignsAt(s, i, key, open) {
			// @ assert lineStart(s, i)
			return true
		}
	}
	return false
}

// HasSection reports whether a line opens the section [name] in any letter case.
//
// @ ensures res == SectionSpec(s, name)
// @ decreases
func HasSection(s, name string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)+1
	// @ invariant forall j int :: { lineStart(s, j) } 0 <= j && j < i && j <= len(s) && lineStart(s, j) ==> !sectionAt(s, j, name)
	// @ decreases len(s) + 1 - i
	for i := 0; i <= len(s); i++ {
		if i != 0 && s[i-1] != '\n' {
			continue
		}
		at := skipGap(s, i)
		if at < len(s) && s[at] == '[' && matches(s, at+1, name) && at+1+len(name) < len(s) && s[at+1+len(name)] == ']' {
			// @ assert lineStart(s, i) && sectionAt(s, i, name)
			return true
		}
	}
	return false
}
