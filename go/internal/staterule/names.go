// Package staterule holds the decisions nas-state may not get wrong: which
// archive member names may be created below staging, which identifiers a
// bundle may carry, and how size and count limits are accounted without
// overflow. Every function is pure over its inputs and verified with Gobra;
// nasstate and stateio perform the effects.
package staterule

import (
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Member names are bounded like PATH_MAX and NAME_MAX.
const (
	MaxMemberNameBytes = 4096
	MaxComponentBytes  = 255
)

/*@
ghost
decreases
pure func lowerHexSpec(c byte) bool { return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') }

ghost
decreases
pure func authorityByteSpec(c byte) bool { return ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '-' }
@*/

// ValidMemberName accepts a clean relative path of at most 4096 bytes whose
// components are at most 255 bytes and which is valid UTF-8.
//
// @ ensures res ==> syspath.RelSpec(s) && len(s) <= MaxMemberNameBytes
// @ decreases
func ValidMemberName(s string) (res bool) {
	if len(s) > MaxMemberNameBytes {
		return false
	}
	if _, err := syspath.NewRel(s); err != nil {
		return false
	}
	run := 0
	// @ invariant 0 <= i && i <= len(s) && 0 <= run && run <= MaxComponentBytes
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			run = 0
		} else if run++; run > MaxComponentBytes {
			return false
		}
	}
	return utf8.ValidString(s)
}

// LowerHex accepts exactly n lowercase hexadecimal digits.
//
// @ ensures res == (len(s) == n && forall i int :: { s[i] } 0 <= i && i < len(s) ==> lowerHexSpec(s[i]))
// @ decreases
func LowerHex(s string, n int) (res bool) {
	if len(s) != n {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> lowerHexSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidAuthorityName accepts [a-z][a-z0-9-]{0,63}, which is also a single
// member name below the payload root.
//
// @ ensures res ==> 1 <= len(s) && len(s) <= 64 && 'a' <= s[0] && s[0] <= 'z'
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> authorityByteSpec(s[i])
// @ decreases
func ValidAuthorityName(s string) (res bool) {
	if len(s) == 0 || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> authorityByteSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
