package generationrule

import "github.com/TheDirepack/Nix-nas/go/internal/inputrule"

// MaxSlot is the number of generations that one revision can have.
const MaxSlot = 9999

/*@
ghost
decreases
pure func nameByte(c byte) bool { return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || c == '-' }

ghost
decreases
pure func revisionSpec(s string) bool {
	return inputrule.ExactSpec(s, inputrule.LowerHex, 40) || inputrule.ExactSpec(s, inputrule.LowerHex, 64)
}

ghost
decreases
pure func digits(s string, lo, hi int) bool {
	return 0 <= lo && lo <= hi && hi <= len(s) && forall i int :: { s[i] } lo <= i && i < hi ==> '0' <= s[i] && s[i] <= '9'
}
@*/

// @ ensures res ==> forall i int :: { name[i] } 0 <= i && i < len(name) ==> nameByte(name[i])
// @ decreases
func plain(name string) (res bool) {
	// @ invariant 0 <= i && i <= len(name)
	// @ invariant forall j int :: { name[j] } 0 <= j && j < i ==> nameByte(name[j])
	// @ decreases len(name) - i
	for i := 0; i < len(name); i++ {
		if c := name[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') && c != '-' {
			return false
		}
	}
	return true
}

// slot reads the number from position start to the end: 2 to MaxSlot, without a
// leading zero.
//
// @ requires 0 <= start && start <= len(name)
// @ ensures ok ==> 2 <= value && value <= MaxSlot && start < len(name) && name[start] != '0' && digits(name, start, len(name))
// @ decreases
func slot(name string, start int) (value int, ok bool) {
	if start == len(name) || len(name)-start > 4 || name[start] == '0' {
		return 0, false
	}
	limit := 1
	// @ invariant start <= i && i <= len(name) && len(name) - start <= 4
	// @ invariant 0 <= value && value < limit
	// @ invariant (i == start ==> limit == 1) && (i == start+1 ==> limit == 10) && (i == start+2 ==> limit == 100)
	// @ invariant (i == start+3 ==> limit == 1000) && (i == start+4 ==> limit == 10000)
	// @ invariant digits(name, start, i)
	// @ decreases len(name) - i
	for i := start; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return 0, false
		}
		value = value*10 + int(name[i]-'0')
		limit *= 10
	}
	return value, value >= 2
}

// ParseName reads the name of a generation directory: a revision, or a revision
// and the number of a later generation of it. Such a name holds no separator and
// no dot, so a directory with it lies directly in the root of the generations.
//
// @ ensures ok ==> revisionSpec(revision) && 1 <= number && number <= MaxSlot
// @ ensures ok ==> len(revision) <= len(name) && name[:len(revision)] == revision
// @ ensures ok && len(revision) < len(name) ==> name[len(revision)] == '-'
// @ ensures ok ==> forall i int :: { name[i] } 0 <= i && i < len(name) ==> nameByte(name[i])
// @ decreases
func ParseName(name string) (revision string, number int, ok bool) {
	size := 40
	if len(name) >= 64 {
		size = 64
	}
	if len(name) < size || !plain(name) || !inputrule.Revision(name[:size]) {
		return "", 0, false
	}
	revision = name[:size]
	if len(name) == size {
		return revision, 1, true
	}
	if name[size] != '-' {
		return "", 0, false
	}
	number, ok = slot(name, size+1)
	if !ok {
		return "", 0, false
	}
	return revision, number, true
}
