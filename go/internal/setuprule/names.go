// Package setuprule holds the decisions first start may not get wrong: which
// names reach privileged commands, which disks may be overwritten, and how
// limits and secret lines are bounded. Every function is pure over its inputs
// and verified with Gobra; nassetup and setupconfig perform the effects.
package setuprule

import (
	"errors"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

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
pure func letterSpec(c byte) bool { return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') }

ghost
decreases
pure func userSpec(c byte) bool { return alnumSpec(c) || c == '_' || c == '.' || c == '-' }

ghost
decreases
pure func nameSpec(c byte) bool { return alnumSpec(c) || c == '_' || c == '.' || c == ':' || c == '-' }

// reservedPool holds for names zpool refuses because they also name a vdev type.
ghost
decreases
pure func reservedPool(s string) bool {
	return s == "log" || strings.HasPrefix(s, "mirror") || strings.HasPrefix(s, "raidz") ||
		strings.HasPrefix(s, "draid") || strings.HasPrefix(s, "spare")
}
@*/

// @ ensures res == alnumSpec(c)
// @ decreases
func isAlnum(c byte) (res bool) {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// @ ensures res == letterSpec(c)
// @ decreases
func isLetter(c byte) (res bool) { return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') }

// @ ensures res == userSpec(c)
// @ decreases
func isUserByte(c byte) (res bool) { return isAlnum(c) || c == '_' || c == '.' || c == '-' }

// @ ensures res == nameSpec(c)
// @ decreases
func isNameByte(c byte) (res bool) {
	return isAlnum(c) || c == '_' || c == '.' || c == ':' || c == '-'
}

// identifier accepts 1 to limit characters of [A-Za-z0-9_.-] after a letter,
// so a name is never an option, a numeric ID, a hidden or parent path, or a
// list separated by "|" or ",".
//
// @ ensures res == (1 <= len(s) && len(s) <= limit && letterSpec(s[0]) && forall i int :: { s[i] } 0 <= i && i < len(s) ==> userSpec(s[i]))
// @ decreases
func identifier(s string, limit int) (res bool) {
	if len(s) == 0 || len(s) > limit || !isLetter(s[0]) {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> userSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if !isUserByte(s[i]) {
			return false
		}
	}
	return true
}

// ValidUsername accepts an Authentik username that can name a personal share.
// A Linux account must also satisfy syspath.NewAccount.
//
// @ ensures res ==> 1 <= len(s) && len(s) <= 64 && letterSpec(s[0])
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> userSpec(s[i])
// @ decreases
func ValidUsername(s string) (res bool) { return identifier(s, 64) }

// ValidGroup accepts an Authentik group name.
//
// @ ensures res ==> 1 <= len(s) && len(s) <= 256 && letterSpec(s[0])
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> userSpec(s[i])
// @ decreases
func ValidGroup(s string) (res bool) { return identifier(s, 256) }

// ValidPool accepts a letter followed by up to 127 of [A-Za-z0-9_.:-], except
// the names zpool reserves.
//
// @ ensures res ==> 1 <= len(s) && len(s) <= 128 && letterSpec(s[0]) && !reservedPool(s)
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> nameSpec(s[i])
// @ decreases
func ValidPool(s string) (res bool) {
	if len(s) == 0 || len(s) > 128 || !isLetter(s[0]) || s == "log" || strings.HasPrefix(s, "mirror") ||
		strings.HasPrefix(s, "raidz") || strings.HasPrefix(s, "draid") || strings.HasPrefix(s, "spare") {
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

// ValidDataset requires pool/component[/component...], where every component
// is a nonempty [A-Za-z0-9_.:-] string other than "." and "..".
//
// @ ensures res ==> 0 < len(pool) && len(pool)+1 < len(s) && len(s) <= 255
// @ ensures res ==> s[:len(pool)] == pool && s[len(pool)] == '/'
// @ ensures res ==> forall i int :: { s[i] } len(pool) <= i && i < len(s) ==> s[i] == '/' || nameSpec(s[i])
// @ ensures res ==> forall i int :: { s[i] } len(pool) <= i && i < len(s) && s[i] == '/' ==> syspath.ComponentSpec(s, i+1)
// @ decreases
func ValidDataset(s, pool string) (res bool) {
	if len(pool) == 0 || len(s) <= len(pool)+1 || len(s) > 255 || s[:len(pool)] != pool || s[len(pool)] != '/' {
		return false
	}
	// @ invariant len(pool) <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } len(pool) <= j && j < i ==> s[j] == '/' || nameSpec(s[j])
	// @ invariant forall j int :: { s[j] } len(pool) <= j && j < i && s[j] == '/' ==> syspath.ComponentSpec(s, j+1)
	// @ decreases len(s) - i
	for i := len(pool); i < len(s); i++ {
		if s[i] == '/' {
			if !syspath.StartsComponent(s, i+1) {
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
