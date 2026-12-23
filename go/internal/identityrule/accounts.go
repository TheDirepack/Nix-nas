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

// Cancellable reports whether an account operation may be abandoned: any that
// has not already ended.
//
// @ ensures res == (status != "complete" && status != "cancelled")
// @ decreases
func Cancellable(status string) (res bool) {
	return status != "complete" && status != "cancelled"
}
