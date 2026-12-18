package identityplan

import "github.com/TheDirepack/Nix-nas/go/internal/identityrule"

// Fixed objects of the appliance in Authentik.
const (
	AutomationRole     = "NAS automation"
	TokenIdentifier    = "nas-automation-api" // #nosec G101 -- the Authentik token identifier, not a credential
	ServiceAccountType = "service_account"
	PortalSlug         = "nas-portal"
	CockpitSlug        = "nas-cockpit"
	SetupSlug          = "nas-setup"
	PortalProvider     = "NAS Portal"
	CockpitProvider    = "NAS Cockpit"
	SetupProvider      = "NAS Setup"
)

// member reports whether s is an element of list.
//
// @ requires forall i int :: { &list[i] } 0 <= i && i < len(list) ==> acc(&list[i], 1/4)
// @ ensures forall i int :: { &list[i] } 0 <= i && i < len(list) ==> acc(&list[i], 1/4)
// @ ensures res == (s elem seq(list))
// @ decreases
func member(list []string, s string) (res bool) {
	// @ invariant 0 <= i && i <= len(list)
	// @ invariant forall j int :: { &list[j] } 0 <= j && j < len(list) ==> acc(&list[j], 1/4)
	// @ invariant forall j int :: { seq(list)[j] } 0 <= j && j < i ==> seq(list)[j] != s
	// @ decreases len(list) - i
	for i := 0; i < len(list); i++ {
		// @ assert seq(list)[i] == list[i]
		if list[i] == s {
			return true
		}
	}
	return false
}

// ApproveCreateUser approves creating an account that the plan manages. The
// account is not reserved, does not exist in the reading, and does not combine
// an administrator role with being disabled.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == CreateUser && ap.target.subject == username
// @ ensures ap != nil ==> !identityrule.ReservedSpec(username) && !present && (active || !admin)
// @ decreases
func (r *Read) ApproveCreateUser(username string, active, admin, present bool) (ap *Approval, refusal Refusal) {
	if identityrule.Reserved(username) {
		return nil, Reserved
	}
	if present {
		return nil, Exists
	}
	if _, ok := identityrule.Effective(active, identityrule.Roles{Admin: admin}); !ok {
		return nil, Role
	}
	return r.grant(CreateUser, username, "", "", active)
}

// ApproveUpdateUser approves replacing the profile, roles and state of an
// existing account. An update that leaves the account something other than an
// enabled administrator needs another enabled administrator in the reading.
//
// @ requires acc(r)
// @ requires forall i int :: { &administrators[i] } 0 <= i && i < len(administrators) ==> acc(&administrators[i], 1/2)
// @ ensures acc(r)
// @ ensures forall i int :: { &administrators[i] } 0 <= i && i < len(administrators) ==> acc(&administrators[i], 1/2)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == UpdateUser && ap.target.subject == username && ap.target.ref == ref
// @ ensures ap != nil ==> !identityrule.ReservedSpec(username) && identityrule.ValidKeySpec(ref) && (active || !admin)
// @ ensures ap != nil && !(active && admin) ==> 0 <= at && at < len(administrators) && administrators[at] != username
// @ decreases
func (r *Read) ApproveUpdateUser(username, ref string, active, admin bool, administrators []string) (ap *Approval, refusal Refusal /*@, ghost at int @*/) {
	if identityrule.Reserved(username) {
		return nil, Reserved /*@, 0 @*/
	}
	if !identityrule.ValidKey(ref) {
		return nil, Invalid /*@, 0 @*/
	}
	if _, ok := identityrule.Effective(active, identityrule.Roles{Admin: admin}); !ok {
		return nil, Role /*@, 0 @*/
	}
	if !active || !admin {
		//lint:ignore S1021 Gobra binds the ghost result of AnotherAdministrator, which := cannot name
		var other bool
		other /*@, at @*/ = identityrule.AnotherAdministrator(administrators, username)
		if !other {
			return nil, NoOtherAdministrator /*@, 0 @*/
		}
	}
	ap, refusal = r.grant(UpdateUser, username, ref, "", active)
	return ap, refusal /*@, at @*/
}

// ApprovePassword approves setting the password of an account that is not
// reserved.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == SetPassword && ap.target.subject == username && ap.target.ref == ref
// @ ensures ap != nil ==> !identityrule.ReservedSpec(username) && identityrule.ValidKeySpec(ref)
// @ decreases
func (r *Read) ApprovePassword(username, ref string) (ap *Approval, refusal Refusal) {
	if identityrule.Reserved(username) {
		return nil, Reserved
	}
	if !identityrule.ValidKey(ref) {
		return nil, Invalid
	}
	return r.grant(SetPassword, username, ref, "", false)
}

// ApproveDeactivate approves disabling an account that the appliance manages
// and is missing from the plan. It needs another enabled administrator in the
// reading.
//
// @ requires acc(r)
// @ requires forall i int :: { &administrators[i] } 0 <= i && i < len(administrators) ==> acc(&administrators[i], 1/2)
// @ ensures acc(r)
// @ ensures forall i int :: { &administrators[i] } 0 <= i && i < len(administrators) ==> acc(&administrators[i], 1/2)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == UpdateUser && ap.target.subject == username && ap.target.ref == ref
// @ ensures ap != nil ==> !identityrule.ReservedSpec(username) && managed && identityrule.ValidKeySpec(ref)
// @ ensures ap != nil ==> 0 <= at && at < len(administrators) && administrators[at] != username
// @ decreases
func (r *Read) ApproveDeactivate(username, ref string, managed bool, administrators []string) (ap *Approval, refusal Refusal /*@, ghost at int @*/) {
	if identityrule.Reserved(username) {
		return nil, Reserved /*@, 0 @*/
	}
	if !managed {
		return nil, Foreign /*@, 0 @*/
	}
	if !identityrule.ValidKey(ref) {
		return nil, Invalid /*@, 0 @*/
	}
	//lint:ignore S1021 Gobra binds the ghost result of AnotherAdministrator, which := cannot name
	var other bool
	other /*@, at @*/ = identityrule.AnotherAdministrator(administrators, username)
	if !other {
		return nil, NoOtherAdministrator /*@, 0 @*/
	}
	ap, refusal = r.grant(UpdateUser, username, ref, "", false)
	return ap, refusal /*@, at @*/
}

// ApproveRetireBootstrap approves deleting the bootstrap account once the
// reading shows the replacement as an enabled administrator that is not
// reserved.
//
// @ requires acc(r)
// @ requires forall i int :: { &administrators[i] } 0 <= i && i < len(administrators) ==> acc(&administrators[i], 1/2)
// @ ensures acc(r)
// @ ensures forall i int :: { &administrators[i] } 0 <= i && i < len(administrators) ==> acc(&administrators[i], 1/2)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == DeleteUser && ap.target.subject == identityrule.BootstrapUser && ap.target.ref == ref
// @ ensures ap != nil ==> identityrule.ValidKeySpec(ref) && !identityrule.ReservedSpec(replacement) && (replacement elem seq(administrators))
// @ decreases
func (r *Read) ApproveRetireBootstrap(ref, replacement string, administrators []string) (ap *Approval, refusal Refusal) {
	if identityrule.Reserved(replacement) {
		return nil, Reserved
	}
	if !identityrule.ValidKey(ref) {
		return nil, Invalid
	}
	if !member(administrators, replacement) {
		return nil, NoOtherAdministrator
	}
	return r.grant(DeleteUser, identityrule.BootstrapUser, ref, "", false)
}

// ApproveGroup approves creating one of the base role groups, or changing its
// superuser flag. Only the administrator group is a superuser group.
//
// @ requires acc(r)
// @ requires forall i int :: { &roles[i] } 0 <= i && i < len(roles) ==> acc(&roles[i], 1/2)
// @ ensures acc(r)
// @ ensures forall i int :: { &roles[i] } 0 <= i && i < len(roles) ==> acc(&roles[i], 1/2)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.subject == name && ap.target.flag == superuser
// @ ensures ap != nil ==> (name elem seq(roles)) && superuser == (name == administrators) && (create ==> ap.target.kind == CreateGroup) && (!create ==> ap.target.kind == SetSuperuser && identityrule.ValidKeySpec(ref) && ap.target.ref == ref)
// @ decreases
func (r *Read) ApproveGroup(name, administrators, ref string, roles []string, superuser, create bool) (ap *Approval, refusal Refusal) {
	if !member(roles, name) || superuser != (name == administrators) {
		return nil, Policy
	}
	if create {
		return r.grant(CreateGroup, name, "", "", superuser)
	}
	if !identityrule.ValidKey(ref) {
		return nil, Invalid
	}
	return r.grant(SetSuperuser, name, ref, "", superuser)
}

// ApproveBootstrapMember approves adding the bootstrap account to the
// administrator group, which is allowed only while the reading shows no
// enabled administrator.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == AddGroupUser && ap.target.subject == username && ap.target.ref == groupRef && ap.target.second == userRef
// @ ensures ap != nil ==> group == administrators && username == identityrule.BootstrapUser && enabledAdministrators == 0 && identityrule.ValidKeySpec(groupRef) && identityrule.ValidKeySpec(userRef)
// @ decreases
func (r *Read) ApproveBootstrapMember(group, administrators, groupRef, username, userRef string, enabledAdministrators int) (ap *Approval, refusal Refusal) {
	if group != administrators || username != identityrule.BootstrapUser || enabledAdministrators != 0 {
		return nil, Policy
	}
	if !identityrule.ValidKey(groupRef) || !identityrule.ValidKey(userRef) {
		return nil, Invalid
	}
	return r.grant(AddGroupUser, username, groupRef, userRef, false)
}

// ApproveServiceAccount approves creating the automation account, which must
// not exist in the reading.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == CreateServiceAccount && ap.target.subject == name
// @ ensures ap != nil ==> name == identityrule.AutomationUser && !present
// @ decreases
func (r *Read) ApproveServiceAccount(name string, present bool) (ap *Approval, refusal Refusal) {
	if name != identityrule.AutomationUser {
		return nil, Policy
	}
	if present {
		return nil, Exists
	}
	return r.grant(CreateServiceAccount, name, "", "", false)
}

// ApproveRoleGrant approves granting the automation role, and only to the
// enabled automation service account.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == AddRoleUser && ap.target.subject == role && ap.target.ref == roleRef && ap.target.second == userRef
// @ ensures ap != nil ==> role == AutomationRole && username == identityrule.AutomationUser && userType == ServiceAccountType && active && identityrule.ValidKeySpec(roleRef) && identityrule.ValidKeySpec(userRef)
// @ decreases
func (r *Read) ApproveRoleGrant(role, roleRef, username, userType, userRef string, active bool) (ap *Approval, refusal Refusal) {
	if role != AutomationRole || username != identityrule.AutomationUser || userType != ServiceAccountType || !active {
		return nil, Policy
	}
	if !identityrule.ValidKey(roleRef) || !identityrule.ValidKey(userRef) {
		return nil, Invalid
	}
	return r.grant(AddRoleUser, role, roleRef, userRef, false)
}

// ApproveToken approves creating the automation token, or replacing its key.
// The token belongs to the enabled automation service account, and an existing
// token must belong to that account too.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.subject == identifier && ap.target.second == userRef
// @ ensures ap != nil ==> identifier == TokenIdentifier && username == identityrule.AutomationUser && userType == ServiceAccountType && active && identityrule.ValidKeySpec(userRef)
// @ ensures ap != nil ==> (create ==> ap.target.kind == CreateToken) && (!create ==> ap.target.kind == SetTokenKey && tokenUser == userRef)
// @ decreases
func (r *Read) ApproveToken(create bool, identifier, username, userType, userRef, tokenUser string, active bool) (ap *Approval, refusal Refusal) {
	if identifier != TokenIdentifier || username != identityrule.AutomationUser || userType != ServiceAccountType || !active {
		return nil, Policy
	}
	if !identityrule.ValidKey(userRef) {
		return nil, Invalid
	}
	if create {
		return r.grant(CreateToken, identifier, "", userRef, false)
	}
	if tokenUser != userRef {
		return nil, Foreign
	}
	return r.grant(SetTokenKey, identifier, "", userRef, false)
}

// ApproveProvider approves a request on one of the appliance's proxy providers.
// Creating one has no key yet.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == kind && ap.target.subject == name && ap.target.ref == ref
// @ ensures ap != nil ==> kind == CreateProvider || kind == UpdateProvider || kind == DeleteProvider
// @ ensures ap != nil ==> name == PortalProvider || name == CockpitProvider || name == SetupProvider
// @ ensures ap != nil && kind != CreateProvider ==> identityrule.ValidKeySpec(ref)
// @ decreases
func (r *Read) ApproveProvider(kind Kind, name, ref string) (ap *Approval, refusal Refusal) {
	if kind != CreateProvider && kind != UpdateProvider && kind != DeleteProvider {
		return nil, Policy
	}
	if name != PortalProvider && name != CockpitProvider && name != SetupProvider {
		return nil, Policy
	}
	if kind != CreateProvider && !identityrule.ValidKey(ref) {
		return nil, Invalid
	}
	return r.grant(kind, name, ref, "", false)
}

// ApproveApplication approves a request on one of the appliance's launcher
// applications.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == kind && ap.target.subject == slug
// @ ensures ap != nil ==> kind == CreateApplication || kind == UpdateApplication || kind == DeleteApplication
// @ ensures ap != nil ==> slug == PortalSlug || slug == CockpitSlug || slug == SetupSlug
// @ decreases
func (r *Read) ApproveApplication(kind Kind, slug string) (ap *Approval, refusal Refusal) {
	if kind != CreateApplication && kind != UpdateApplication && kind != DeleteApplication {
		return nil, Policy
	}
	if slug != PortalSlug && slug != CockpitSlug && slug != SetupSlug {
		return nil, Policy
	}
	return r.grant(kind, slug, "", "", false)
}

// ApproveOutpost approves changing the providers of the embedded outpost.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == UpdateOutpost && ap.target.ref == ref
// @ ensures ap != nil ==> embedded && identityrule.ValidKeySpec(ref)
// @ decreases
func (r *Read) ApproveOutpost(ref string, embedded bool) (ap *Approval, refusal Refusal) {
	if !embedded {
		return nil, Policy
	}
	if !identityrule.ValidKey(ref) {
		return nil, Invalid
	}
	return r.grant(UpdateOutpost, "", ref, "", false)
}
