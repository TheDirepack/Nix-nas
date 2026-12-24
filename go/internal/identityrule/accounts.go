package identityrule

// Roles are the base identity roles of one account.
type Roles struct {
	Admin    bool
	User     bool
	Guest    bool
	Disabled bool
}

// Effective is the role set an account plan grants. An active account always
// has a role and never the disabled marker; an inactive one has only that
// marker, and an inactive administrator is refused.
//
// @ ensures ok == (active || !wanted.Admin)
// @ ensures ok && active ==> !res.Disabled && (res.Admin || res.User || res.Guest)
// @ ensures ok && active ==> res.Admin == wanted.Admin && res.Guest == wanted.Guest
// @ ensures ok && !active ==> res == Roles{Disabled: true}
// @ ensures !ok ==> res == Roles{}
// @ decreases
func Effective(active bool, wanted Roles) (res Roles, ok bool) {
	if !active {
		if wanted.Admin {
			return Roles{}, false
		}
		return Roles{Disabled: true}, true
	}
	wanted.Disabled = false
	if !wanted.Admin && !wanted.Guest {
		wanted.User = true
	}
	return wanted, true
}

// AnotherAdministrator reports whether an administrator other than leaving is
// left, which every demotion, deactivation and deletion requires.
//
// @ requires forall i int :: { &administrators[i] } 0 <= i && i < len(administrators) ==> acc(&administrators[i], 1/2)
// @ ensures forall i int :: { &administrators[i] } 0 <= i && i < len(administrators) ==> acc(&administrators[i], 1/2)
// @ ensures res ==> 0 <= at && at < len(administrators) && administrators[at] != leaving
// @ ensures !res ==> forall i int :: { administrators[i] } 0 <= i && i < len(administrators) ==> administrators[i] == leaving
// @ decreases
func AnotherAdministrator(administrators []string, leaving string) (res bool /*@, ghost at int @*/) {
	// @ invariant 0 <= i && i <= len(administrators)
	// @ invariant forall j int :: { &administrators[j] } 0 <= j && j < len(administrators) ==> acc(&administrators[j], 1/2)
	// @ invariant forall j int :: { administrators[j] } 0 <= j && j < i ==> administrators[j] == leaving
	// @ decreases len(administrators) - i
	for i := 0; i < len(administrators); i++ {
		if administrators[i] != leaving {
			return true /*@, i @*/
		}
	}
	return false /*@, 0 @*/
}

// RoleChange is what an account command asks for.
type RoleChange struct {
	// Named says that the command names the roles: they replace the current ones.
	Named bool
	Roles Roles
	// Administrator adds the administrator role.
	Administrator bool
	Enable        bool
	Disable       bool
}

// RoleVerdict says whether a RoleChange applies.
type RoleVerdict int

const (
	RolesAssigned RoleVerdict = iota
	// RolesNoAccount: there is no account to disable.
	RolesNoAccount
	// RolesConflict: a disabled account keeps no role.
	RolesConflict
	// RolesMarker: the disabled marker is not a role that a command may name.
	RolesMarker
	// RolesInactive: a disabled account gets no role before it is enabled.
	RolesInactive
	// RolesUnknown: disabling removed the roles, so enabling must name them.
	RolesUnknown
)

/*@
// AdminSpec holds when the administrator role was asked for or was there.
ghost
decreases
pure func AdminSpec(known bool, current Roles, change RoleChange) bool {
	return change.Administrator || (change.Named ? change.Roles.Admin : known && current.Admin)
}
@*/

// Assign decides the roles and the activity of one account after a command.
// known says that the account exists; active and current describe it then. Only
// an explicit enable makes a disabled account active, and only an explicit
// request adds the administrator role.
//
// @ ensures verdict == RolesAssigned && nowActive ==> !res.Disabled && (res.Admin || res.User || res.Guest)
// @ ensures verdict == RolesAssigned && nowActive ==> res.Admin == AdminSpec(known, current, change)
// @ ensures verdict == RolesAssigned && !nowActive ==> res == Roles{Disabled: true}
// @ ensures verdict == RolesAssigned && known && !active && nowActive ==> change.Enable && !change.Disable
// @ ensures verdict == RolesAssigned && change.Disable ==> known && !nowActive && !change.Named && !change.Administrator
// @ ensures verdict == RolesAssigned && !nowActive ==> known && !change.Named && !change.Administrator
// @ ensures verdict != RolesAssigned ==> res == Roles{} && !nowActive
// @ decreases
func Assign(known, active bool, current Roles, change RoleChange) (res Roles, nowActive bool, verdict RoleVerdict) {
	grants := change.Named || change.Administrator
	if change.Disable {
		if !known {
			return Roles{}, false, RolesNoAccount
		}
		if grants {
			return Roles{}, false, RolesConflict
		}
		return Roles{Disabled: true}, false, RolesAssigned
	}
	if change.Named && change.Roles.Disabled {
		return Roles{}, false, RolesMarker
	}
	if known && !active && !change.Enable {
		if grants || current.Admin {
			return Roles{}, false, RolesInactive
		}
		return Roles{Disabled: true}, false, RolesAssigned
	}
	wanted := Roles{User: true}
	if change.Named {
		wanted = change.Roles
	} else if known {
		wanted = current
	}
	if change.Administrator {
		wanted.Admin = true
	}
	if change.Enable && !wanted.Admin && !wanted.User && !wanted.Guest {
		return Roles{}, false, RolesUnknown
	}
	res, _ = Effective(true, wanted)
	return res, true, RolesAssigned
}
