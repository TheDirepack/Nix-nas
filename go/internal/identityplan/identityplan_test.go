package identityplan

import "testing"

const (
	deviceA = "AAAAAAA-BBBBBBX-CCCCCCC-DDDDDDR-EEEEEEE-FFFFFFL-2222222-7777777"
	deviceB = "BBBBBBB-BBBBBBN-CCCCCCC-DDDDDDR-EEEEEEE-FFFFFFL-2222222-7777777"
)

type decision func(*Read) (*Approval, Refusal)

// check runs a decision on a fresh reading and expects the refusal, and then
// that a refused decision spent nothing.
func check(t *testing.T, name string, decide decision, want Refusal, kind Kind) {
	t.Helper()
	read := NewRead(7)
	ap, refusal := decide(read)
	if refusal != want || (ap != nil) != (want == Approved) {
		t.Fatalf("%s: refusal=%v approval=%v, want %v", name, refusal, ap, want)
	}
	if want != Approved {
		if read.spent {
			t.Fatalf("%s: a refusal spent the reading", name)
		}
		return
	}
	target, ok := ap.Take(kind)
	if !ok || target.Kind() != kind || target.Read() != 7 || !read.spent {
		t.Fatalf("%s: take = %+v %v", name, target, ok)
	}
	if _, again := ap.Take(kind); again {
		t.Fatalf("%s: an approval was spent twice", name)
	}
}

func TestAccountDecisions(t *testing.T) {
	admins := []string{"alice", "bob"}
	alone := []string{"alice"}
	for name, c := range map[string]struct {
		decide decision
		want   Refusal
		kind   Kind
	}{
		"create":              {func(r *Read) (*Approval, Refusal) { return r.ApproveCreateUser("carol", true, false, false) }, Approved, CreateUser},
		"create reserved":     {func(r *Read) (*Approval, Refusal) { return r.ApproveCreateUser("akadmin", true, false, false) }, Reserved, CreateUser},
		"create outpost":      {func(r *Read) (*Approval, Refusal) { return r.ApproveCreateUser("ak-outpost-1", true, false, false) }, Reserved, CreateUser},
		"create present":      {func(r *Read) (*Approval, Refusal) { return r.ApproveCreateUser("carol", true, false, true) }, Exists, CreateUser},
		"create disabled adm": {func(r *Read) (*Approval, Refusal) { return r.ApproveCreateUser("carol", false, true, false) }, Role, CreateUser},
		"update admin stays":  {func(r *Read) (*Approval, Refusal) { return r.ApproveUpdateUser("alice", "5", true, true, alone) }, Approved, UpdateUser},
		"update demote":       {func(r *Read) (*Approval, Refusal) { return r.ApproveUpdateUser("alice", "5", true, false, admins) }, Approved, UpdateUser},
		"demote last":         {func(r *Read) (*Approval, Refusal) { return r.ApproveUpdateUser("alice", "5", true, false, alone) }, NoOtherAdministrator, UpdateUser},
		"disable last":        {func(r *Read) (*Approval, Refusal) { return r.ApproveUpdateUser("alice", "5", false, false, alone) }, NoOtherAdministrator, UpdateUser},
		"disable admin":       {func(r *Read) (*Approval, Refusal) { return r.ApproveUpdateUser("alice", "5", false, true, admins) }, Role, UpdateUser},
		"update reserved":     {func(r *Read) (*Approval, Refusal) { return r.ApproveUpdateUser("akadmin", "5", true, true, admins) }, Reserved, UpdateUser},
		"update bad key":      {func(r *Read) (*Approval, Refusal) { return r.ApproveUpdateUser("alice", "../5", true, true, admins) }, Invalid, UpdateUser},
		"password":            {func(r *Read) (*Approval, Refusal) { return r.ApprovePassword("alice", "5") }, Approved, SetPassword},
		"password reserved":   {func(r *Read) (*Approval, Refusal) { return r.ApprovePassword("nas-automation", "5") }, Reserved, SetPassword},
		"password bad key":    {func(r *Read) (*Approval, Refusal) { return r.ApprovePassword("alice", "5/set") }, Invalid, SetPassword},
		"retire":              {func(r *Read) (*Approval, Refusal) { return r.ApproveRetireBootstrap("1", "alice", admins) }, Approved, DeleteUser},
		"retire to reserved": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveRetireBootstrap("1", "akadmin", []string{"akadmin"})
		}, Reserved, DeleteUser},
		"retire to nobody": {func(r *Read) (*Approval, Refusal) { return r.ApproveRetireBootstrap("1", "carol", admins) }, NoOtherAdministrator, DeleteUser},
		"retire bad key":   {func(r *Read) (*Approval, Refusal) { return r.ApproveRetireBootstrap("a b", "alice", admins) }, Invalid, DeleteUser},
	} {
		check(t, name, c.decide, c.want, c.kind)
	}
}

func TestAnApprovalNamesItsTarget(t *testing.T) {
	ap, _ := NewRead(1).ApproveUpdateUser("alice", "5", true, true, nil)
	target, ok := ap.Take(UpdateUser)
	if !ok || target.Subject() != "alice" || target.Ref() != "5" || !target.Flag() || target.Second() != "" {
		t.Fatalf("target = %+v", target)
	}
	ap, _ = NewRead(1).ApproveBootstrapMember("nas_admin", "nas_admin", "g", "akadmin", "1", 0)
	if target, _ := ap.Take(AddGroupUser); target.Ref() != "g" || target.Second() != "1" || target.Subject() != "akadmin" {
		t.Fatalf("target = %+v", target)
	}
}

func TestOneReadingApprovesOneRequest(t *testing.T) {
	read := NewRead(3)
	first, refusal := read.ApprovePassword("alice", "5")
	if first == nil || refusal != Approved {
		t.Fatalf("first = %v %v", first, refusal)
	}
	second, refusal := read.ApprovePassword("alice", "5")
	if second != nil || refusal != Spent {
		t.Fatalf("a second request used the same reading: %v %v", second, refusal)
	}
	if next, refusal := NewRead(4).ApprovePassword("alice", "5"); next == nil || refusal != Approved {
		t.Fatal("a new reading approves again")
	}
}

func TestAnApprovalIsForItsKindAndForOneRequest(t *testing.T) {
	ap, _ := NewRead(1).ApprovePassword("alice", "5")
	if _, ok := ap.Take(DeleteUser); ok {
		t.Fatal("an approval served another kind of request")
	}
	if _, ok := ap.Take(SetPassword); !ok {
		t.Fatal("a refused take spent the approval")
	}
	if _, ok := ap.Take(SetPassword); ok {
		t.Fatal("an approval was spent twice")
	}
	var none *Approval
	if _, ok := none.Take(SetPassword); ok {
		t.Fatal("no approval authorized a request")
	}
	if _, ok := ap.Take(NoKind); ok {
		t.Fatal("NoKind authorized a request")
	}
	if target, ok := (&Approval{}).Take(NoKind); ok || target.Kind() != NoKind {
		t.Fatal("a zero approval authorized a request")
	}
}

func TestGroupDecisions(t *testing.T) {
	roles := []string{"nas_admin", "nas_user", "nas_guest", "nas_disabled"}
	for name, c := range map[string]struct {
		decide decision
		want   Refusal
		kind   Kind
	}{
		"create admin": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveGroup("nas_admin", "nas_admin", "", roles, true, true)
		}, Approved, CreateGroup},
		"create user": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveGroup("nas_user", "nas_admin", "", roles, false, true)
		}, Approved, CreateGroup},
		"superuser user": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveGroup("nas_user", "nas_admin", "", roles, true, true)
		}, Policy, CreateGroup},
		"plain admin": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveGroup("nas_admin", "nas_admin", "", roles, false, true)
		}, Policy, CreateGroup},
		"other group": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveGroup("friends", "nas_admin", "", roles, false, true)
		}, Policy, CreateGroup},
		"correct flag": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveGroup("nas_admin", "nas_admin", "g1", roles, true, false)
		}, Approved, SetSuperuser},
		"correct bad key": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveGroup("nas_admin", "nas_admin", "g/1", roles, true, false)
		}, Invalid, SetSuperuser},
		"member": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveBootstrapMember("nas_admin", "nas_admin", "g", "akadmin", "1", 0)
		}, Approved, AddGroupUser},
		"member other grp": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveBootstrapMember("nas_user", "nas_admin", "g", "akadmin", "1", 0)
		}, Policy, AddGroupUser},
		"member other usr": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveBootstrapMember("nas_admin", "nas_admin", "g", "alice", "1", 0)
		}, Policy, AddGroupUser},
		"member with adm": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveBootstrapMember("nas_admin", "nas_admin", "g", "akadmin", "1", 1)
		}, Policy, AddGroupUser},
		"member bad group": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveBootstrapMember("nas_admin", "nas_admin", "", "akadmin", "1", 0)
		}, Invalid, AddGroupUser},
		"member bad user": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveBootstrapMember("nas_admin", "nas_admin", "g", "akadmin", "1.5", 0)
		}, Invalid, AddGroupUser},
	} {
		check(t, name, c.decide, c.want, c.kind)
	}
}

func TestAutomationDecisions(t *testing.T) {
	for name, c := range map[string]struct {
		decide decision
		want   Refusal
		kind   Kind
	}{
		"account":         {func(r *Read) (*Approval, Refusal) { return r.ApproveServiceAccount("nas-automation", false) }, Approved, CreateServiceAccount},
		"account named":   {func(r *Read) (*Approval, Refusal) { return r.ApproveServiceAccount("alice", false) }, Policy, CreateServiceAccount},
		"account present": {func(r *Read) (*Approval, Refusal) { return r.ApproveServiceAccount("nas-automation", true) }, Exists, CreateServiceAccount},
		"role": {func(r *Read) (*Approval, Refusal) {
			return grantRole(r, AutomationRole, "nas-automation", "service_account", true)
		}, Approved, AddRoleUser},
		"role other": {func(r *Read) (*Approval, Refusal) {
			return grantRole(r, "NAS admin", "nas-automation", "service_account", true)
		}, Policy, AddRoleUser},
		"role to user": {func(r *Read) (*Approval, Refusal) {
			return grantRole(r, AutomationRole, "alice", "service_account", true)
		}, Policy, AddRoleUser},
		"role to login": {func(r *Read) (*Approval, Refusal) {
			return grantRole(r, AutomationRole, "nas-automation", "internal", true)
		}, Policy, AddRoleUser},
		"role to disabled": {func(r *Read) (*Approval, Refusal) {
			return grantRole(r, AutomationRole, "nas-automation", "service_account", false)
		}, Policy, AddRoleUser},
		"role bad key": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveRoleGrant(AutomationRole, "r r", "nas-automation", "service_account", "42", true)
		}, Invalid, AddRoleUser},
		"role bad user key": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveRoleGrant(AutomationRole, "r", "nas-automation", "service_account", "", true)
		}, Invalid, AddRoleUser},
		"token": {func(r *Read) (*Approval, Refusal) { return token(r, true, TokenIdentifier, "nas-automation", "42", "") }, Approved, CreateToken},
		"token key": {func(r *Read) (*Approval, Refusal) {
			return token(r, false, TokenIdentifier, "nas-automation", "42", "42")
		}, Approved, SetTokenKey},
		"token foreign": {func(r *Read) (*Approval, Refusal) {
			return token(r, false, TokenIdentifier, "nas-automation", "42", "7")
		}, Foreign, SetTokenKey},
		"token named":   {func(r *Read) (*Approval, Refusal) { return token(r, true, "other", "nas-automation", "42", "") }, Policy, CreateToken},
		"token of user": {func(r *Read) (*Approval, Refusal) { return token(r, true, TokenIdentifier, "alice", "42", "") }, Policy, CreateToken},
		"token bad key": {func(r *Read) (*Approval, Refusal) {
			return token(r, true, TokenIdentifier, "nas-automation", "4 2", "")
		}, Invalid, CreateToken},
	} {
		check(t, name, c.decide, c.want, c.kind)
	}
}

func grantRole(r *Read, role, user, userType string, active bool) (*Approval, Refusal) {
	return r.ApproveRoleGrant(role, "role", user, userType, "42", active)
}

func token(r *Read, create bool, identifier, user, userKey, tokenUser string) (*Approval, Refusal) {
	return r.ApproveToken(create, identifier, user, "service_account", userKey, tokenUser, true)
}

func TestLauncherDecisions(t *testing.T) {
	for name, c := range map[string]struct {
		decide decision
		want   Refusal
		kind   Kind
	}{
		"provider create":  {func(r *Read) (*Approval, Refusal) { return r.ApproveProvider(CreateProvider, PortalProvider, "") }, Approved, CreateProvider},
		"provider update":  {func(r *Read) (*Approval, Refusal) { return r.ApproveProvider(UpdateProvider, CockpitProvider, "11") }, Approved, UpdateProvider},
		"provider delete":  {func(r *Read) (*Approval, Refusal) { return r.ApproveProvider(DeleteProvider, CockpitProvider, "11") }, Approved, DeleteProvider},
		"provider kind":    {func(r *Read) (*Approval, Refusal) { return r.ApproveProvider(DeleteUser, CockpitProvider, "11") }, Policy, DeleteUser},
		"provider name":    {func(r *Read) (*Approval, Refusal) { return r.ApproveProvider(DeleteProvider, "Mail", "11") }, Policy, DeleteProvider},
		"provider key":     {func(r *Read) (*Approval, Refusal) { return r.ApproveProvider(DeleteProvider, CockpitProvider, "") }, Invalid, DeleteProvider},
		"app create":       {func(r *Read) (*Approval, Refusal) { return r.ApproveApplication(CreateApplication, PortalSlug) }, Approved, CreateApplication},
		"app update":       {func(r *Read) (*Approval, Refusal) { return r.ApproveApplication(UpdateApplication, CockpitSlug) }, Approved, UpdateApplication},
		"app delete":       {func(r *Read) (*Approval, Refusal) { return r.ApproveApplication(DeleteApplication, CockpitSlug) }, Approved, DeleteApplication},
		"app kind":         {func(r *Read) (*Approval, Refusal) { return r.ApproveApplication(DeleteProvider, CockpitSlug) }, Policy, DeleteProvider},
		"app slug":         {func(r *Read) (*Approval, Refusal) { return r.ApproveApplication(DeleteApplication, "mail") }, Policy, DeleteApplication},
		"outpost":          {func(r *Read) (*Approval, Refusal) { return r.ApproveOutpost("7", true) }, Approved, UpdateOutpost},
		"outpost other":    {func(r *Read) (*Approval, Refusal) { return r.ApproveOutpost("7", false) }, Policy, UpdateOutpost},
		"outpost bad key":  {func(r *Read) (*Approval, Refusal) { return r.ApproveOutpost("", true) }, Invalid, UpdateOutpost},
		"restart required": {func(r *Read) (*Approval, Refusal) { return r.ApproveRestart(true) }, Approved, Restart},
		"restart no need":  {func(r *Read) (*Approval, Refusal) { return r.ApproveRestart(false) }, NotNeeded, Restart},
	} {
		check(t, name, c.decide, c.want, c.kind)
	}
}

func TestSyncthingDecisions(t *testing.T) {
	folder := "nas-alice-backup"
	for name, c := range map[string]struct {
		decide decision
		want   Refusal
		kind   Kind
	}{
		"put new folder": {func(r *Read) (*Approval, Refusal) { return r.ApprovePutFolder(folder, nil, nil) }, Approved, PutFolder},
		"put owned folder": {func(r *Read) (*Approval, Refusal) {
			return r.ApprovePutFolder(folder, []string{folder}, []string{folder})
		}, Approved, PutFolder},
		"put foreign folder": {func(r *Read) (*Approval, Refusal) { return r.ApprovePutFolder(folder, []string{folder}, nil) }, Foreign, PutFolder},
		"put manual folder":  {func(r *Read) (*Approval, Refusal) { return r.ApprovePutFolder("manual", nil, nil) }, Invalid, PutFolder},
		"put new device":     {func(r *Read) (*Approval, Refusal) { return r.ApprovePutDevice(deviceA, nil, nil) }, Approved, PutDevice},
		"put owned device": {func(r *Read) (*Approval, Refusal) {
			return r.ApprovePutDevice(deviceA, []string{deviceA}, []string{deviceA})
		}, Approved, PutDevice},
		"put foreign device": {func(r *Read) (*Approval, Refusal) {
			return r.ApprovePutDevice(deviceA, []string{deviceA}, []string{deviceB})
		}, Foreign, PutDevice},
		"put bad device": {func(r *Read) (*Approval, Refusal) { return r.ApprovePutDevice("alice", nil, nil) }, Invalid, PutDevice},
		"delete folder": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveDeleteFolder(folder, []string{folder}, []string{folder}, nil)
		}, Approved, DeleteFolder},
		"delete foreign folder": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveDeleteFolder(folder, nil, []string{folder}, nil)
		}, NotDeletable, DeleteFolder},
		"delete wanted folder": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveDeleteFolder(folder, []string{folder}, []string{folder}, []string{folder})
		}, NotDeletable, DeleteFolder},
		"delete absent folder": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveDeleteFolder(folder, []string{folder}, nil, nil)
		}, NotDeletable, DeleteFolder},
		"delete manual folder": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveDeleteFolder("manual", []string{"manual"}, []string{"manual"}, nil)
		}, Invalid, DeleteFolder},
		"delete device": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveDeleteDevice(deviceA, []string{deviceA}, []string{deviceA}, nil)
		}, Approved, DeleteDevice},
		"delete foreign device": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveDeleteDevice(deviceA, []string{deviceB}, []string{deviceA}, nil)
		}, NotDeletable, DeleteDevice},
		"delete bad device": {func(r *Read) (*Approval, Refusal) {
			return r.ApproveDeleteDevice("x", []string{"x"}, []string{"x"}, nil)
		}, Invalid, DeleteDevice},
	} {
		check(t, name, c.decide, c.want, c.kind)
	}
}

func TestApproveCapabilityKeepsAgentsBelowTheAdministrators(t *testing.T) {
	for name, test := range map[string]struct {
		service, group, user string
		superuser, admin     bool
		username             string
		want                 Refusal
	}{
		"an account":               {"photos", "g", "7", false, false, "alice", Approved},
		"Cockpit":                  {"cockpit", "g", "7", false, false, "alice", Policy},
		"a superuser group":        {"photos", "g", "7", true, false, "alice", Policy},
		"an administrator":         {"photos", "g", "7", false, true, "alice", Policy},
		"a reserved account":       {"photos", "g", "7", false, false, "akadmin", Policy},
		"a group without a key":    {"photos", "", "7", false, false, "alice", Invalid},
		"an account without a key": {"photos", "g", "", false, false, "alice", Invalid},
	} {
		for _, grant := range []bool{true, false} {
			ap, refusal := (&Read{}).ApproveCapability(grant, test.service, "access", test.group, test.superuser, test.username, test.user, test.admin)
			if refusal != test.want || (ap != nil) != (test.want == Approved) {
				t.Errorf("%s, grant %t: %v, %v", name, grant, ap, refusal)
			}
		}
	}
}
