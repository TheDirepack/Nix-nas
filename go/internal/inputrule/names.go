// +gobra

package inputrule

import (
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const maxHostname = 253

/*@
ghost
decreases
pure func dotName(s string) bool { return len(s) <= 2 && forall i int :: { s[i] } 0 <= i && i < len(s) ==> s[i] == '.' }

ghost
decreases
pure func hostByte(b byte) bool { return In(Alnum, b) || b == '-' || b == '.' }

// HostSpec holds for dot-separated labels of letters, digits and inner hyphens.
ghost
decreases
pure func HostSpec(s string) bool {
	return 0 < len(s) && len(s) <= maxHostname && In(Alnum, s[0]) && In(Alnum, s[len(s)-1]) &&
		(forall i int :: { s[i] } 0 <= i && i < len(s) ==> hostByte(s[i])) &&
		forall i int :: { s[i] } 0 < i && i+1 < len(s) && s[i] == '.' ==> In(Alnum, s[i-1]) && In(Alnum, s[i+1])
}

// DatasetSpec holds for nonempty components, none of them "." or "..".
ghost
decreases
pure func DatasetSpec(s string) bool {
	return 0 < len(s) && In(Letters, s[0]) &&
		(forall i int :: { s[i] } 0 <= i && i < len(s) ==> In(DatasetBytes, s[i]) || s[i] == '/') &&
		forall i int :: { s[i] } 0 <= i && i < len(s) && s[i] == '/' ==> syspath.ComponentSpec(s, i+1)
}

ghost
decreases
pure func identitySpec(s string) bool {
	return WordSpec(s, LettersUnder, FileBytes, 64) || WordSpec(s, Digits, Digits, 10)
}
@*/

// @ ensures res == dotName(s)
// @ decreases
func isDotName(s string) (res bool) {
	return len(s) == 0 || (len(s) == 1 && s[0] == '.') || (len(s) == 2 && s[0] == '.' && s[1] == '.')
}

// Unit accepts a unit name that systemctl cannot read as an option and that
// ends in one of the three suffixes.
//
// @ ensures res ==> syspath.UnitSpec(s)
// @ ensures res ==> strings.HasSuffix(s, a) || strings.HasSuffix(s, b) || strings.HasSuffix(s, c)
// @ decreases
func Unit(s, a, b, c string) (res bool) {
	if _, err := syspath.NewUnit(s); err != nil {
		return false
	}
	return strings.HasSuffix(s, a) || strings.HasSuffix(s, b) || strings.HasSuffix(s, c)
}

// Generated returns the service that a name generated as
// prefix+<service>+suffix belongs to.
//
// @ ensures ok ==> routerule.IDSpec(service) && BetweenSpec(name, prefix, suffix, service)
// @ ensures !ok ==> service == ""
// @ decreases
func Generated(name, prefix, suffix string) (service string, ok bool) {
	service, ok = Between(name, prefix, suffix)
	if !ok || !routerule.ValidID(service) {
		return "", false
	}
	return service, true
}

// Interface accepts a kernel network interface name: 1 to 15 bytes, not an
// option and neither "." nor "..", which would leave /sys/class/net.
//
// @ ensures res == (0 < len(s) && len(s) <= 15 && RunSpec(s, 0, len(s), NameBytes) && s[0] != '-' && !dotName(s))
// @ decreases
func Interface(s string) (res bool) {
	return 0 < len(s) && len(s) <= 15 && run(s, 0, len(s), NameBytes) && s[0] != '-' && !isDotName(s)
}

// FileName accepts a single directory entry of 1 to limit bytes.
//
// @ ensures res == (0 < len(s) && len(s) <= limit && RunSpec(s, 0, len(s), FileBytes) && !dotName(s))
// @ decreases
func FileName(s string, limit int) (res bool) {
	return 0 < len(s) && len(s) <= limit && run(s, 0, len(s), FileBytes) && !isDotName(s)
}

// Identity accepts a user or group for User= and Group=: a name or a number.
//
// @ ensures res == identitySpec(s)
// @ decreases
func Identity(s string) (res bool) {
	return Word(s, LettersUnder, FileBytes, 64) || Word(s, Digits, Digits, 10)
}

// Capability accepts a Linux capability name.
//
// @ ensures res ==> 4 < len(s) && s[:4] == "CAP_" && RunSpec(s, 4, len(s), UpperName)
// @ decreases
func Capability(s string) (res bool) {
	return len(s) > 4 && s[:4] == "CAP_" && run(s, 4, len(s), UpperName)
}

// Binary accepts the absolute clean path of an executable without a byte that
// a unit file or a shell would interpret.
//
// @ ensures res == (syspath.CleanSpec(s) && 1 < len(s) && RunSpec(s, 0, len(s), BinaryBytes))
// @ decreases
func Binary(s string) (res bool) {
	if _, err := syspath.NewAbs(s); err != nil {
		return false
	}
	return len(s) > 1 && run(s, 0, len(s), BinaryBytes)
}

// Dataset accepts a ZFS dataset name. It cannot be an option, name a snapshot
// or bookmark, or hold an empty, "." or ".." component.
//
// @ ensures res == DatasetSpec(s)
// @ decreases
func Dataset(s string) (res bool) {
	if len(s) == 0 || !member(Letters, s[0]) {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> In(DatasetBytes, s[j]) || s[j] == '/'
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i && s[j] == '/' ==> syspath.ComponentSpec(s, j+1)
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			if !syspath.StartsComponent(s, i+1) {
				return false
			}
		} else if !member(DatasetBytes, s[i]) {
			return false
		}
	}
	return true
}

// Hostname accepts a DNS host name with labels of at most 63 bytes. It holds
// no byte that a Caddyfile, a URL or a header list gives a meaning.
//
// @ ensures res ==> HostSpec(s)
// @ decreases
func Hostname(s string) (res bool) {
	if len(s) == 0 || len(s) > maxHostname || !member(Alnum, s[0]) || !member(Alnum, s[len(s)-1]) {
		return false
	}
	label := 0
	// @ invariant 0 <= i && i <= len(s) && 0 <= label && label <= 63
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> hostByte(s[j])
	// @ invariant forall j int :: { s[j] } 0 < j && j < i && j+1 < len(s) && s[j] == '.' ==> In(Alnum, s[j-1]) && In(Alnum, s[j+1])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			if i == 0 || i+1 == len(s) || !member(Alnum, s[i-1]) || !member(Alnum, s[i+1]) {
				return false
			}
			label = 0
			continue
		}
		label++
		if label > 63 || (!member(Alnum, s[i]) && s[i] != '-') {
			return false
		}
	}
	return true
}
