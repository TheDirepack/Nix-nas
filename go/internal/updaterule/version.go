// Package updaterule decides about updates of the images of applications.
package updaterule

// Version is the tag of an image that names a version: an optional v, one to
// four numbers with dots, and an ending such as -alpine. An absent number is 0.
type Version struct {
	Count                      int
	Major, Minor, Patch, Build int
	V                          bool
	Ending                     string
}

const maxNumber = 1000000000

/*@
ghost
decreases
pure func (v Version) Valid() bool {
	return 1 <= v.Count && v.Count <= 4 && 0 <= v.Major && 0 <= v.Minor && 0 <= v.Patch && 0 <= v.Build
}

// SameKind holds for two tags of the same series, such as 1.2.3-alpine and
// 1.3.0-alpine. 1.3 is another kind: it stands for a moving version.
ghost
decreases
pure func SameKind(a, b Version) bool {
	return a.Count == b.Count && a.V == b.V && a.Ending == b.Ending
}

ghost
decreases
pure func Later(a, b Version) bool {
	return b.Major > a.Major || (b.Major == a.Major && (b.Minor > a.Minor || (b.Minor == a.Minor &&
		(b.Patch > a.Patch || (b.Patch == a.Patch && b.Build > a.Build)))))
}

// SameLine holds when the numbers promise that nothing breaks. Below 1.0 the
// second number makes that promise.
ghost
decreases
pure func SameLine(a, b Version) bool {
	return a.Major == b.Major && (a.Major == 0 ==> a.Minor == b.Minor)
}
@*/

// number reads the digits at i and returns the position after them. A number
// with a leading zero, such as a month, is read too.
//
// @ requires 0 <= i && i <= len(s)
// @ ensures i <= next && next <= len(s) && 0 <= value
// @ ensures ok ==> i < next
// @ decreases
func number(s string, i int) (value, next int, ok bool) {
	next = i
	// @ invariant i <= next && next <= len(s) && 0 <= value && value < maxNumber
	// @ decreases len(s) - next
	for next < len(s) && s[next] >= '0' && s[next] <= '9' {
		value = value*10 + int(s[next]-'0')
		if value < 0 || value >= maxNumber {
			return 0, i, false
		}
		next++
	}
	return value, next, next > i
}

// ParseVersion reads a tag. A tag such as latest names no version.
//
// @ ensures ok ==> v.Valid()
// @ decreases
func ParseVersion(tag string) (v Version, ok bool) {
	i := 0
	if len(tag) != 0 && tag[0] == 'v' {
		v.V, i = true, 1
	}
	value, next, found := number(tag, i)
	if !found {
		return Version{}, false
	}
	v.Major, v.Count, i = value, 1, next
	// @ invariant v.Valid() && 0 <= i && i <= len(tag)
	// @ decreases len(tag) - i
	for i < len(tag) && tag[i] == '.' {
		value, next, found = number(tag, i+1)
		if !found || v.Count == 4 {
			return Version{}, false
		}
		switch v.Count {
		case 1:
			v.Minor = value
		case 2:
			v.Patch = value
		default:
			v.Build = value
		}
		v.Count, i = v.Count+1, next
	}
	if i < len(tag) && tag[i] != '-' && tag[i] != '_' {
		return Version{}, false
	}
	v.Ending = tag[i:]
	return v, true
}

// Follows reports whether next is a later version of the same kind. Unless the
// administrator asked for more, it stays in the line of the present one.
//
// @ requires current.Valid() && next.Valid()
// @ ensures res == (SameKind(current, next) && Later(current, next) && (breaking || SameLine(current, next)))
// @ decreases
func Follows(current, next Version, breaking bool) (res bool) {
	if current.Count != next.Count || current.V != next.V || current.Ending != next.Ending {
		return false
	}
	if current.Major != next.Major {
		return breaking && next.Major > current.Major
	}
	if current.Minor != next.Minor {
		return next.Minor > current.Minor && (breaking || current.Major != 0)
	}
	if current.Patch != next.Patch {
		return next.Patch > current.Patch
	}
	return next.Build > current.Build
}
