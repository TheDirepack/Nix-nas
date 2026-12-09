// Package setuprule holds the decisions first start may not get wrong: which
// names reach privileged commands, which disks may be overwritten, and how
// limits and secret lines are bounded. Every function is pure over its inputs
// and verified with Gobra; nassetup and setupconfig perform the effects.
package setuprule

import "errors"

// Identifier validation failures.
var (
	ErrUsername = errors.New("invalid user identifier")
	ErrGroup    = errors.New("invalid group name")
	ErrPool     = errors.New("invalid ZFS pool name")
	ErrDataset  = errors.New("invalid ZFS dataset name")
	ErrDigest   = errors.New("invalid plan digest")
)

/*@
ghost
decreases
pure func alnumSpec(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

ghost
decreases
pure func userSpec(c byte) bool { return alnumSpec(c) || c == '_' || c == '.' || c == '-' }

ghost
decreases
pure func nameSpec(c byte) bool { return alnumSpec(c) || c == '_' || c == '.' || c == ':' || c == '-' }

// componentSpec holds when a nonempty component other than "." and ".."
// starts at i.
ghost
decreases
pure func componentSpec(s string, i int) bool {
	return 0 <= i && i < len(s) && s[i] != '/' &&
		(s[i] == '.' ==> i+1 < len(s) && s[i+1] != '/' && (s[i+1] == '.' ==> i+2 < len(s) && s[i+2] != '/'))
}
@*/

// @ ensures res == alnumSpec(c)
// @ decreases
func isAlnum(c byte) (res bool) {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// @ ensures res == nameSpec(c)
// @ decreases
func isNameByte(c byte) (res bool) {
	return isAlnum(c) || c == '_' || c == '.' || c == ':' || c == '-'
}

// ValidUsername accepts 1-64 characters of [A-Za-z0-9_.-] starting alphanumeric.
//
// @ ensures res ==> 1 <= len(s) && len(s) <= 64 && alnumSpec(s[0])
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> userSpec(s[i])
// @ decreases
func ValidUsername(s string) (res bool) {
	if len(s) == 0 || len(s) > 64 || !isAlnum(s[0]) {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> userSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// ValidGroup accepts 1-256 printable ASCII characters without spaces.
//
// @ ensures res ==> 1 <= len(s) && len(s) <= 256
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> ' ' < s[i] && s[i] < 127
// @ decreases
func ValidGroup(s string) (res bool) {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> ' ' < s[j] && s[j] < 127
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 127 {
			return false
		}
	}
	return true
}

// ValidPool accepts a letter followed by up to 127 of [A-Za-z0-9_.:-].
//
// @ ensures res ==> 1 <= len(s) && len(s) <= 128 && alnumSpec(s[0]) && !('0' <= s[0] && s[0] <= '9')
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> nameSpec(s[i])
// @ decreases
func ValidPool(s string) (res bool) {
	if len(s) == 0 || len(s) > 128 || !isAlnum(s[0]) || ('0' <= s[0] && s[0] <= '9') {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> nameSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if !isNameByte(s[i]) {
			return false
		}
	}
	return true
}

// @ ensures res == componentSpec(s, i)
// @ decreases
func startsComponent(s string, i int) (res bool) {
	if i < 0 || i >= len(s) || s[i] == '/' {
		return false
	}
	if s[i] != '.' {
		return true
	}
	if i+1 >= len(s) || s[i+1] == '/' {
		return false
	}
	return s[i+1] != '.' || (i+2 < len(s) && s[i+2] != '/')
}

// ValidDataset requires pool/component[/component...], where every component
// is a nonempty [A-Za-z0-9_.:-] string other than "." and "..".
//
// @ ensures res ==> 0 < len(pool) && len(pool)+1 < len(s) && len(s) <= 255
// @ ensures res ==> s[:len(pool)] == pool && s[len(pool)] == '/'
// @ ensures res ==> forall i int :: { s[i] } len(pool) <= i && i < len(s) ==> s[i] == '/' || nameSpec(s[i])
// @ ensures res ==> forall i int :: { s[i] } len(pool) <= i && i < len(s) && s[i] == '/' ==> componentSpec(s, i+1)
// @ decreases
func ValidDataset(s, pool string) (res bool) {
	if len(pool) == 0 || len(s) <= len(pool)+1 || len(s) > 255 || s[:len(pool)] != pool || s[len(pool)] != '/' {
		return false
	}
	// @ invariant len(pool) <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } len(pool) <= j && j < i ==> s[j] == '/' || nameSpec(s[j])
	// @ invariant forall j int :: { s[j] } len(pool) <= j && j < i && s[j] == '/' ==> componentSpec(s, j+1)
	// @ decreases len(s) - i
	for i := len(pool); i < len(s); i++ {
		if s[i] == '/' {
			if !startsComponent(s, i+1) {
				return false
			}
		} else if !isNameByte(s[i]) {
			return false
		}
	}
	return true
}

// ValidDigest accepts exactly 64 lowercase hexadecimal digits.
//
// @ ensures res ==> len(s) == 64
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> ('0' <= s[i] && s[i] <= '9') || ('a' <= s[i] && s[i] <= 'f')
// @ decreases
func ValidDigest(s string) (res bool) {
	if len(s) != 64 {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> ('0' <= s[j] && s[j] <= '9') || ('a' <= s[j] && s[j] <= 'f')
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9') && !('a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}
