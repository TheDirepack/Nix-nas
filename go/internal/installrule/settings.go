package installrule

import (
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Literal is a Nix string literal with its quotes. Only Quote builds one, so
// text of this type cannot end the string or start an interpolation.
type Literal struct{ text string }

/*@
ghost
decreases
pure func plainByte(b byte) bool { return 0x20 <= b && b <= 0x7e && b != '"' && b != '\\' && b != '$' }

// PlainSpec holds for text that a Nix string literal stands for unchanged.
ghost
decreases
pure func PlainSpec(s string) bool {
	return forall i int :: { s[i] } 0 <= i && i < len(s) ==> plainByte(s[i])
}

ghost
decreases
pure func (l Literal) Holds(s string) bool { return PlainSpec(s) && l.text == "\"" + s + "\"" }
@*/

// Quote returns s as a Nix string literal. It refuses every byte with a meaning
// inside one instead of escaping it, because no answer needs such a byte.
//
// @ ensures ok ==> res.Holds(s)
// @ ensures !ok ==> res.text == ""
// @ decreases
func Quote(s string) (res Literal, ok bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> plainByte(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b > 0x7e || b == '"' || b == '\\' || b == '$' {
			return Literal{}, false
		}
	}
	return Literal{text: "\"" + s + "\""}, true
}

// String is the literal with its quotes.
//
// @ ensures res == l.text
// @ decreases
func (l Literal) String() (res string) { return l.text }

/*@
ghost
decreases
pure func labelByte(b byte) bool { return ('a' <= b && b <= 'z') || ('0' <= b && b <= '9') || b == '-' }

// HostSpec holds for one lowercase DNS label.
ghost
decreases
pure func HostSpec(s string) bool {
	return 0 < len(s) && len(s) <= 63 && s != "localhost" && s[0] != '-' && s[len(s)-1] != '-' &&
		forall i int :: { s[i] } 0 <= i && i < len(s) ==> labelByte(s[i])
}

ghost
decreases
pure func AdminSpec(s string) bool {
	return syspath.AccountSpec(s) && s != "root" && s != "nobody" && s != "akadmin"
}

ghost
decreases
pure func KeySpec(s string) bool {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-sha2-") || strings.HasPrefix(s, "sk-")
}
@*/

// Host accepts the name of the NAS: one lowercase DNS label, because
// multicast DNS publishes it below .local.
//
// @ ensures res == HostSpec(s)
// @ decreases
func Host(s string) (res bool) {
	if len(s) == 0 || len(s) > 63 || s == "localhost" || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> labelByte(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !('a' <= b && b <= 'z') && !('0' <= b && b <= '9') && b != '-' {
			return false
		}
	}
	return true
}

// Interface accepts a network interface that can be the trusted one.
//
// @ ensures res ==> s != "lo" && len(s) <= 15 && inputrule.RunSpec(s, 0, len(s), inputrule.NameBytes)
// @ decreases
func Interface(s string) (res bool) { return s != "lo" && inputrule.Interface(s) }

// Administrator accepts the name of the recovery account. Setup owns akadmin.
//
// @ ensures res == AdminSpec(s)
// @ decreases
func Administrator(s string) (res bool) {
	_, err := syspath.NewAccount(s)
	return err == nil && s != "root" && s != "nobody" && s != "akadmin"
}

// Key accepts the type of an OpenSSH public key. ssh-keygen checks the rest.
//
// @ ensures res == KeySpec(s)
// @ decreases
func Key(s string) (res bool) {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-sha2-") || strings.HasPrefix(s, "sk-")
}

/*@
ghost
decreases
pure func HostIDSpec(s string) bool {
	return inputrule.ExactSpec(s, inputrule.LowerHex, 8) && s != "00000000" && s != "8425e349" && s != "4b327644"
}
@*/

// HostID accepts a networking.hostId that identifies one machine: no
// placeholder and no value of a published example. The assertion in
// modules/nas/config/validation.nix must accept exactly the same values.
//
// @ ensures res == HostIDSpec(s)
// @ decreases
func HostID(s string) (res bool) {
	return s != "00000000" && s != "8425e349" && s != "4b327644" && inputrule.Exact(s, inputrule.LowerHex, 8)
}

// Answers are the values of one installation as text.
type Answers struct {
	Host          string
	HostID        string
	Interface     string
	Administrator string
	// Key is empty without a key for SSH.
	Key string
	// BootDisk is the stable path of the system disk.
	BootDisk string
}

// Settings are the answers that may enter local.nix. Only Accept builds them.
type Settings struct {
	host, hostID, iface, administrator, key, bootDisk Literal
}

// Field names an answer.
type Field int

// Fields, in the order Accept checks them.
const (
	NoField Field = iota
	HostField
	HostIDField
	InterfaceField
	AdministratorField
	KeyField
	BootDiskField
)

/*@
// AcceptedSpec holds when every setting is the literal of an answer that
// satisfies its own grammar.
ghost
decreases
pure func AcceptedSpec(s Settings, a Answers) bool {
	return HostSpec(a.Host) && s.host.Holds(a.Host) &&
		HostIDSpec(a.HostID) && s.hostID.Holds(a.HostID) &&
		a.Interface != "lo" && s.iface.Holds(a.Interface) &&
		AdminSpec(a.Administrator) && s.administrator.Holds(a.Administrator) &&
		(a.Key == "" || KeySpec(a.Key)) && s.key.Holds(a.Key) &&
		StableSpec(a.BootDisk) && s.bootDisk.Holds(a.BootDisk)
}
@*/

// Accept admits a into local.nix, or names the first answer that it refuses.
//
// @ ensures refused == NoField ==> AcceptedSpec(res, a)
// @ ensures refused != NoField ==> res == Settings{}
// @ decreases
func Accept(a Answers) (res Settings, refused Field) {
	host, ok := Quote(a.Host)
	if !ok || !Host(a.Host) {
		return Settings{}, HostField
	}
	hostID, ok := Quote(a.HostID)
	if !ok || !HostID(a.HostID) {
		return Settings{}, HostIDField
	}
	iface, ok := Quote(a.Interface)
	if !ok || !Interface(a.Interface) {
		return Settings{}, InterfaceField
	}
	administrator, ok := Quote(a.Administrator)
	if !ok || !Administrator(a.Administrator) {
		return Settings{}, AdministratorField
	}
	key, ok := Quote(a.Key)
	if !ok || (a.Key != "" && !Key(a.Key)) {
		return Settings{}, KeyField
	}
	bootDisk, ok := Quote(a.BootDisk)
	if !ok || !stable(a.BootDisk) {
		return Settings{}, BootDiskField
	}
	return Settings{host: host, hostID: hostID, iface: iface, administrator: administrator, key: key, bootDisk: bootDisk}, NoField
}
