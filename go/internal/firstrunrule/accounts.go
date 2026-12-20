package firstrunrule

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
