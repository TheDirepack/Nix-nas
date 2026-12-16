package restorerule

/*@
ghost
requires 0 <= i && i <= len(s)
ensures i <= res && res <= len(s)
decreases len(s) - i
pure func digitEnd(s string, i int) (res int) {
	return i < len(s) && '0' <= s[i] && s[i] <= '9' ? digitEnd(s, i+1) : i
}

// PrefixSpec is the length of the leading "digits.digits." of a version, or
// 0 when it has none.
ghost
ensures 0 <= res && res <= len(s)
decreases
pure func PrefixSpec(s string) (res int) {
	return digitEnd(s, 0) == 0 ? 0 :
		digitEnd(s, 0) >= len(s) ? 0 :
		s[digitEnd(s, 0)] != '.' ? 0 :
		digitEnd(s, digitEnd(s, 0)+1) == digitEnd(s, 0)+1 ? 0 :
		digitEnd(s, digitEnd(s, 0)+1) >= len(s) ? 0 :
		s[digitEnd(s, digitEnd(s, 0)+1)] != '.' ? 0 :
		digitEnd(s, digitEnd(s, 0)+1) + 1
}

// CompatibleSpec: a producer is compatible when it has the same major and
// minor version as this appliance, or the appliance version is unknown.
ghost
decreases
pure func CompatibleSpec(producer, current string) bool {
	return current == "unknown" ||
		(PrefixSpec(producer) > 0 && PrefixSpec(producer) == PrefixSpec(current) &&
			producer[:PrefixSpec(producer)] == current[:PrefixSpec(current)])
}

ghost
decreases
pure func PruneSpec(index, retain int64, pinned, expired bool) bool {
	return !pinned && (index >= retain || expired)
}
@*/

// digits returns the end of the run of ASCII digits starting at i.
//
// @ requires 0 <= i && i <= len(s)
// @ ensures res == digitEnd(s, i) && i <= res && res <= len(s)
// @ decreases
func digits(s string, i int) (res int) {
	// @ invariant i <= j && j <= len(s) && digitEnd(s, i) == digitEnd(s, j)
	// @ decreases len(s) - j
	for j := i; ; j++ {
		if j >= len(s) || s[j] < '0' || s[j] > '9' {
			return j
		}
	}
}

// prefix is the length of the leading "digits.digits." of s, or 0.
//
// @ ensures res == PrefixSpec(s) && 0 <= res && res <= len(s)
// @ decreases
func prefix(s string) (res int) {
	a := digits(s, 0)
	if a == 0 || a >= len(s) || s[a] != '.' {
		return 0
	}
	b := digits(s, a+1)
	if b == a+1 || b >= len(s) || s[b] != '.' {
		return 0
	}
	return b + 1
}

// CompatibleVersion decides whether a bundle written by producer may be
// restored by current. A different major or minor version is refused in both
// directions, so a bundle from a newer appliance is refused like an older one.
//
// @ ensures res == CompatibleSpec(producer, current)
// @ decreases
func CompatibleVersion(producer, current string) (res bool) {
	if current == "unknown" {
		return true
	}
	n, m := prefix(producer), prefix(current)
	return n > 0 && n == m && producer[:n] == current[:m]
}

// SupportedFormat accepts a manifest only when its schema and registry
// versions are exactly the ones this code writes.
//
// @ ensures res == (schema == wantSchema && registry == wantRegistry)
// @ decreases
func SupportedFormat(schema, registry, wantSchema, wantRegistry int) (res bool) {
	return schema == wantSchema && registry == wantRegistry
}

// Prune decides whether the rollback bundle at index (newest first) is
// removed: never a pinned one, otherwise one beyond the retention count or
// older than the retention age.
//
// @ ensures res == PruneSpec(index, retain, pinned, expired)
// @ ensures pinned ==> !res
// @ ensures !pinned && index < retain && !expired ==> !res
// @ decreases
func Prune(index, retain int64, pinned, expired bool) (res bool) {
	return !pinned && (index >= retain || expired)
}
