package inputrule

import "github.com/TheDirepack/Nix-nas/go/internal/v2policy"

/*@
ghost
requires 0 <= i && i <= len(s)
ensures gapEnd(s, i) <= res && res <= len(s)
decreases
pure func keyEnd(s string, i int) (res int) { return skip(s, gapEnd(s, i), AlnumUnder, false) }

// foreignAt holds when the line at i assigns a key that is not in known.
ghost
requires 0 <= i && i <= len(s) && acc(known, _)
decreases
pure func foreignAt(s string, i int, known []string) bool {
	return gapEnd(s, i) < keyEnd(s, i) && equalsAfter(s, keyEnd(s, i)) &&
		!v2policy.ContainsSpec(known, s[gapEnd(s, i):keyEnd(s, i)])
}

ghost
decreases
pure func imageByte(b byte) bool { return fileSpec(b) || b == ':' || b == '/' || b == '@' }

// ImageSpec holds for an image name that is no option, has no transport such
// as "dir:/path" and no byte that a unit file expands.
ghost
decreases
pure func ImageSpec(s string) bool {
	return 0 < len(s) && len(s) <= 512 && In(Alnum, s[0]) &&
		(forall i int :: { s[i] } 0 <= i && i < len(s) ==> imageByte(s[i])) &&
		forall i int :: { s[i] } 0 < i && i < len(s) && s[i] == '/' ==> s[i-1] != ':' && s[i-1] != '/'
}
@*/

// UnknownKey returns the place of the first key in an ini-style text that is
// not in known, or 0, 0. Every line counts, also one that a parser may read as
// a continuation, so no spelling hides an assignment.
//
// @ requires acc(known, 1/2)
// @ ensures acc(known, 1/2) && 0 <= from && from <= to && to <= len(s)
// @ ensures to == 0 ==> forall i int :: { lineStart(s, i) } 0 <= i && i <= len(s) && lineStart(s, i) ==> !foreignAt(s, i, known)
// @ decreases
func UnknownKey(s string, known []string) (from, to int) {
	// @ invariant acc(known, 1/2) && 0 <= i && i <= len(s)+1
	// @ invariant forall j int :: { lineStart(s, j) } 0 <= j && j < i && j <= len(s) && lineStart(s, j) ==> !foreignAt(s, j, known)
	// @ decreases len(s) + 1 - i
	for i := 0; i <= len(s); i++ {
		if i != 0 && s[i-1] != '\n' {
			continue
		}
		start := skipGap(s, i)
		end := runEnd(s, start, AlnumUnder, false)
		if start == end {
			continue
		}
		after := skipGap(s, end)
		if after < len(s) && s[after] == '=' && !v2policy.Contains(known, s[start:end]) {
			return start, end
		}
	}
	return 0, 0
}

// Image accepts an OCI image reference: registry, path, tag and digest. A
// transport prefix, which reads an image from a host path, is refused.
//
// @ ensures res == ImageSpec(s)
// @ decreases
func Image(s string) (res bool) {
	if len(s) == 0 || len(s) > 512 || !member(Alnum, s[0]) {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> imageByte(s[j])
	// @ invariant forall j int :: { s[j] } 0 < j && j < i && s[j] == '/' ==> s[j-1] != ':' && s[j-1] != '/'
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if !isFile(s[i]) && s[i] != ':' && s[i] != '/' && s[i] != '@' {
			return false
		}
		if i > 0 && s[i] == '/' && (s[i-1] == ':' || s[i-1] == '/') {
			return false
		}
	}
	return true
}

// NamedVolume splits a volume of the form name:/target[:options]. The name
// cannot be a path, so the volume cannot show a host directory.
//
// @ ensures ok ==> 0 < colon && colon+1 < len(s) && s[colon] == ':' && s[colon+1] == '/' && WordInSpec(s, 0, colon, Alnum, FileBytes)
// @ decreases
func NamedVolume(s string) (colon int, ok bool) {
	at := indexFrom(s, ':', 0)
	return at, at+1 < len(s) && s[at+1] == '/' && wordIn(s, 0, at, Alnum, FileBytes)
}
