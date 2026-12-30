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
