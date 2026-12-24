package firststartrule

import (
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// AdministratorLinuxGroups are the supplementary groups of the permanent
// administrator's Linux account, as documented for the installation.
const AdministratorLinuxGroups = "wheel,nas-administrators,nas-operations"

// AccountOK accepts a username that setup may create in Authentik: a valid
// name that Authentik and the appliance do not own (the bootstrap
// administrator, the automation account and Authentik's outposts).
//
// @ ensures res ==> 1 <= len(name) && len(name) <= 64 && !identityrule.ReservedSpec(name)
// @ decreases
func AccountOK(name string) (res bool) {
	return setuprule.ValidUsername(name) && !identityrule.Reserved(name)
}

// AdministratorOK additionally requires a Linux account name, because the
// administrator is the one identity that id, useradd and chown receive by name.
//
// @ ensures res ==> 1 <= len(name) && len(name) <= 64 && !identityrule.ReservedSpec(name) && syspath.AccountSpec(name)
// @ decreases
func AdministratorOK(name string) (res bool) {
	if !AccountOK(name) {
		return false
	}
	_, err := syspath.NewAccount(name)
	return err == nil
}

/*@
ghost
decreases
pure func lockSpec(c byte) bool { return c == '!' || c == '*' }
@*/

// FirstLoginOpen decides from the shadow entry of the disposable administrator
// whether setup may set a new password. That must never replace one that the
// owner chose. pending says that setup set a password and was interrupted
// before it expired it. A password that is locked keeps its hash behind the
// mark, so it is a choice too.
//
// @ ensures pending ==> open
// @ ensures open && !pending && !(forall i int :: { hash[i] } 0 <= i && i < len(hash) ==> lockSpec(hash[i])) ==> lastChange == "0" && hash[0] != '!'
// @ ensures (forall i int :: { hash[i] } 0 <= i && i < len(hash) ==> lockSpec(hash[i])) ==> open
// @ decreases
func FirstLoginOpen(hash, lastChange string, pending bool) (open bool) {
	if pending {
		return true
	}
	// @ invariant 0 <= i && i <= len(hash)
	// @ invariant forall j int :: { hash[j] } 0 <= j && j < i ==> lockSpec(hash[j])
	// @ decreases len(hash) - i
	for i := 0; i < len(hash); i++ {
		if hash[i] != '!' && hash[i] != '*' {
			return lastChange == "0" && hash[0] != '!'
		}
	}
	return true
}
