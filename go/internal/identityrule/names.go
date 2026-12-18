// Package identityrule holds the identity decisions that must not go wrong:
// which names and keys reach an API path, where credentials may be sent, when
// a request may be repeated, which Syncthing objects may be changed, and when
// an administrator may be removed. Every function is pure over its inputs and
// verified with Gobra; package identity performs the effects.
package identityrule

import (
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// Accounts that account plans may not touch.
const (
	BootstrapUser  = "akadmin"
	AutomationUser = "nas-automation"
	authentikOwned = "ak-"
)

const (
	folderPrefix = "nas-"
	folderSuffix = "-backup"
	deviceLength = 63
	maxKeyLength = 128
)

/*@
ghost
decreases
pure func digitSpec(c byte) bool { return '0' <= c && c <= '9' }

ghost
decreases
pure func alnumSpec(c byte) bool {
	return digitSpec(c) || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

ghost
decreases
pure func keySpec(c byte) bool { return alnumSpec(c) || c == '_' || c == '-' }

ghost
decreases
pure func deviceSpec(i int, c byte) bool {
	return i % 8 == 7 ? c == '-' : (('A' <= c && c <= 'Z') || ('2' <= c && c <= '7'))
}

// ReservedSpec is what Reserved decides.
ghost
decreases
pure func ReservedSpec(s string) bool {
	return s == BootstrapUser || s == AutomationUser || strings.HasPrefix(s, authentikOwned)
}

// ValidKeySpec is what ValidKey decides.
ghost
decreases
pure func ValidKeySpec(s string) bool {
	return 1 <= len(s) && len(s) <= maxKeyLength && forall i int :: { s[i] } 0 <= i && i < len(s) ==> keySpec(s[i])
}

// ValidDeviceSpec is what ValidDevice decides.
ghost
decreases
pure func ValidDeviceSpec(s string) bool {
	return len(s) == deviceLength && forall i int :: { s[i] } 0 <= i && i < len(s) ==> deviceSpec(i, s[i])
}
@*/

// @ ensures res == digitSpec(c)
// @ decreases
func isDigit(c byte) (res bool) { return '0' <= c && c <= '9' }

// @ ensures res == alnumSpec(c)
// @ decreases
func isAlnum(c byte) (res bool) {
	return isDigit(c) || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// Reserved reports the accounts that Authentik or the appliance itself owns:
// the bootstrap administrator, the automation account and Authentik's outposts.
//
// @ ensures res == ReservedSpec(s)
// @ decreases
func Reserved(s string) (res bool) {
	return s == BootstrapUser || s == AutomationUser || strings.HasPrefix(s, authentikOwned)
}

// ValidKey accepts a string primary key of 1 to 128 of [A-Za-z0-9_-], so a key
// is always exactly one URL path segment and never "." or "..".
//
// @ ensures res == ValidKeySpec(s)
// @ decreases
func ValidKey(s string) (res bool) {
	if len(s) == 0 || len(s) > maxKeyLength {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> keySpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ValidDevice accepts a Syncthing device ID: eight dash-separated groups of
// seven base32 characters.
//
// @ ensures res == ValidDeviceSpec(s)
// @ decreases
func ValidDevice(s string) (res bool) {
	if len(s) != deviceLength {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> deviceSpec(j, s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i%8 == 7 {
			if c != '-' {
				return false
			}
		} else if !('A' <= c && c <= 'Z') && !('2' <= c && c <= '7') {
			return false
		}
	}
	return true
}

// FolderFor is the managed Syncthing folder ID of a user.
//
// @ ensures res == folderPrefix+user+folderSuffix
// @ decreases
func FolderFor(user string) (res string) { return folderPrefix + user + folderSuffix }

// ManagedFolder accepts exactly the folder IDs that FolderFor builds from a
// valid username, and returns that username.
//
// @ ensures ok ==> len(id) == len(folderPrefix)+len(user)+len(folderSuffix)
// @ ensures ok ==> id[:len(folderPrefix)] == folderPrefix && id[len(id)-len(folderSuffix):] == folderSuffix
// @ ensures ok ==> user == id[len(folderPrefix):len(id)-len(folderSuffix)]
// @ ensures ok ==> 1 <= len(user) && len(user) <= 64
// @ ensures ok ==> forall i int :: { user[i] } 0 <= i && i < len(user) ==> alnumSpec(user[i]) || user[i] == '_' || user[i] == '.' || user[i] == '-'
// @ decreases
func ManagedFolder(id string) (user string, ok bool) {
	if len(id) <= len(folderPrefix)+len(folderSuffix) || id[:len(folderPrefix)] != folderPrefix ||
		id[len(id)-len(folderSuffix):] != folderSuffix {
		return "", false
	}
	user = id[len(folderPrefix) : len(id)-len(folderSuffix)]
	if !setuprule.ValidUsername(user) {
		return "", false
	}
	return user, true
}
