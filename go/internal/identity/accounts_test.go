package identity

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func accountAK(t *testing.T) *fakeAK {
	t.Helper()
	noSleep(t)
	previous := ensureGroups
	ensureGroups = func(Authentik) (GroupsResult, error) { return GroupsResult{}, nil }
	t.Cleanup(func() { ensureGroups = previous })
	f := newFakeAK(t)
	baseRoleGroups(f)
	f.groups = append(f.groups, GroupRecord{PK: spk("app"), Name: group("application.demo.access")})
	f.nextPK = 100
	return f
}

func addManaged(f *fakeAK, n int64, name string, active bool, groups ...string) {
	addUser(f, n, name, active, groups...)
	f.users[len(f.users)-1].Attributes = Attributes{managedAttribute: []byte("true")}
}

func mustPlan(t *testing.T, accounts string, extra ...string) AccountPlan {
	t.Helper()
	plan, err := ParseAccountPlan([]byte(planWith(accounts, extra...)))
	noError(t, err)
	return plan
}

func TestApplyAccountPlanCreatesUserAndSetsPassword(t *testing.T) {
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	plan := mustPlan(t, accountJSON(`attributes={"department": "home"}`, `password="temporary-secret"`))
	result, err := ApplyAccountPlan(f, plan)
	noError(t, err)
	wantJSON(t, result.Created, `["alice"]`)
	wantJSON(t, result.PasswordsChanged, `["alice"]`)
	body := f.called("CreateUserBody")[0]
	for _, want := range []string{`"type":"internal"`, `"path":"users"`, `"nasManagedBySetup":true`, `"department":"home"`, `"groups":["nas_users"]`} {
		if !strings.Contains(body, want) {
			t.Errorf("create body %s lacks %s", body, want)
		}
	}
	if !reflect.DeepEqual(f.called("PasswordValue"), []string{"PasswordValue temporary-secret"}) {
		t.Fatalf("calls = %v", f.calls)
	}
	if text := fmt.Sprintf("%+v", result); strings.Contains(text, "temporary-secret") {
		t.Fatalf("password leaked: %s", text)
	}
}

func TestApplyAccountPlanUpdatesUserAndPreservesApplicationAssignment(t *testing.T) {
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addUser(f, 7, "alice", true, "nas_users", "app")
	f.users[1].Attributes = attrs(t, `{"existing": "kept", "nasManagedBySetup": true}`)
	plan := mustPlan(t, accountJSON(`attributes={"new": "value"}`))
	result, err := ApplyAccountPlan(f, plan)
	noError(t, err)
	wantJSON(t, result.Updated, `["alice"]`)
	alice := f.users[1]
	if !slices.Contains(alice.GroupPKs, spk("app")) || !slices.Contains(alice.GroupPKs, spk("nas_users")) || alice.Name != "Alice" {
		t.Fatalf("alice = %+v", alice)
	}
	if !alice.Attributes.Equal(attrs(t, `{"existing": "kept", "new": "value", "nasManagedBySetup": true}`)) {
		t.Fatalf("attributes = %v", alice.Attributes)
	}
}

func TestApplyAccountPlanDeactivatesOnlySetupManagedMissingUsers(t *testing.T) {
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addManaged(f, 8, "old-managed", true, "nas_users", "app")
	addUser(f, 9, "manual", true, "nas_users")
	plan := mustPlan(t, accountJSON(`username="admin"`, `name="Admin"`, `email="admin@example.test"`, `groups=["nas_admin"]`),
		`"deactivateMissingManagedAccounts": true`)
	plan.DeactivateMissing = true
	result, err := ApplyAccountPlan(f, plan)
	noError(t, err)
	wantJSON(t, result.Deactivated, `["old-managed"]`)
	managed := f.users[1]
	if managed.Active || !slices.Contains(managed.GroupPKs, spk("nas_disabled")) || !slices.Contains(managed.GroupPKs, spk("app")) ||
		slices.Contains(managed.GroupPKs, spk("nas_users")) {
		t.Fatalf("managed = %+v", managed)
	}
	if !f.users[2].Active {
		t.Fatal("an unmanaged account was deactivated")
	}
}

func TestApplyAccountPlanRejectsAdminLockoutAndMissingReservedRoles(t *testing.T) {
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	plan := mustPlan(t, accountJSON(`username="admin"`, `active=false`, `groups=[]`))
	_, err := ApplyAccountPlan(f, plan)
	wantError(t, err, "leave no enabled members")
	if len(f.mutations()) != 0 {
		t.Fatalf("mutations = %v", f.mutations())
	}
	// A refused plan does not stand in the way of another one.
	_, err = ApplyAccountPlan(f, mustPlan(t, accountJSON()))
	noError(t, err)

	f = newFakeAK(t)
	f.groups = []GroupRecord{{PK: spk("a"), Name: RoleAdmin()}, {PK: spk("u"), Name: RoleUser()}}
	_, err = ApplyAccountPlan(f, mustPlan(t, ""))
	wantError(t, err, "Reserved groups are missing")
}

func TestPreviewAccountPlanClassifiesCreateUpdatePasswordAndDeactivate(t *testing.T) {
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addUser(f, 2, "alice", true)
	addManaged(f, 3, "old", true)
	addUser(f, 4, "manual", true)
	plan := mustPlan(t, accountJSON(`password="new-secret"`)+", "+accountJSON(`username="bob"`))
	plan.DeactivateMissing = true
	result, err := PreviewAccountPlan(f, plan)
	noError(t, err)
	wantJSON(t, result, `{"schemaVersion": 1, "create": ["bob"], "update": ["alice"], "passwordChange": ["alice"],
		"deactivate": ["old"], "applied": false}`)
	if strings.Contains(fmt.Sprintf("%+v", result), "new-secret") || len(f.mutations()) != 0 {
		t.Fatal("preview leaked a password or mutated")
	}
}

func TestExportAccountReportsOnlyBaseRolesAndAttributes(t *testing.T) {
	f := accountAK(t)
	addUser(f, 7, "alice", true, "nas_users", "app")
	f.users[0].Attributes = attrs(t, `{"x": 1}`)
	result, err := ExportAccount(f, "alice")
	noError(t, err)
	wantJSON(t, result, `{"username": "alice", "name": "alice", "email": "alice@example.test", "active": true,
		"groups": ["nas_users"], "attributes": {"x": 1}}`)
	_, err = ExportAccount(f, "ghost")
	wantError(t, err, "does not exist")
	_, err = ExportAccount(f, "../bad")
	wantError(t, err, "not safe")
}

// replacement is a plan that promotes bob before it demotes or deactivates
// alice, the only administrator.
func replacement(t *testing.T, deactivate bool) (*fakeAK, AccountPlan) {
	t.Helper()
	f := accountAK(t)
	addManaged(f, 1, "alice", true, "nas_admin", "app")
	addUser(f, 2, "bob", true, "nas_users", "app")
	bob := accountJSON(`username="bob"`, `name="Bob"`, `email="bob@example.test"`, `groups=["nas_admin"]`, `password="replacement-secret"`)
	if deactivate {
		plan := mustPlan(t, bob)
		plan.DeactivateMissing = true
		return f, plan
	}
	return f, mustPlan(t, accountJSON()+", "+bob)
}

func enabledAdministrators(f *fakeAK) []string {
	var out []string
	for _, u := range f.users {
		if u.Active && slices.Contains(u.GroupPKs, spk("nas_admin")) {
			out = append(out, u.Username)
		}
	}
	return out
}

func TestAnInterruptedReplacementKeepsAnAdministratorAndCanBeRepeated(t *testing.T) {
	for _, deactivate := range []bool{false, true} {
		f, plan := replacement(t, deactivate)
		f.fail = func(op, arg string) error {
			if op == "UpdateUser" && strings.HasPrefix(arg, "1 ") {
				return syncErr("HTTP 400 update of alice rejected")
			}
			return nil
		}
		_, err := ApplyAccountPlan(f, plan)
		wantError(t, err, "update of alice rejected. Already changed: bob. Repeat the command")
		if got := enabledAdministrators(f); !reflect.DeepEqual(got, []string{"alice", "bob"}) {
			t.Fatalf("administrators = %v", got)
		}
		f.fail = nil
		result, err := ApplyAccountPlan(f, plan)
		noError(t, err)
		wantJSON(t, result.Administrators, `["bob"]`)
		for _, user := range f.users {
			if !slices.Contains(user.GroupPKs, spk("app")) {
				t.Errorf("%s lost its application assignment", user.Username)
			}
		}
	}
}

func TestUnappliedPromotionCannotAuthorizeDemotionOrDeactivation(t *testing.T) {
	for _, deactivate := range []bool{false, true} {
		f, plan := replacement(t, deactivate)
		f.ignore = func(op, arg string) bool { return op == "UpdateUser" && strings.HasPrefix(arg, "2 ") }
		_, err := ApplyAccountPlan(f, plan)
		wantError(t, err, "no other enabled explicit nas_admin administrator")
		if got := enabledAdministrators(f); !reflect.DeepEqual(got, []string{"alice"}) || len(f.called("UpdateUser 1 ")) != 0 {
			t.Fatalf("administrators=%v calls=%v", got, f.calls)
		}
	}
}

func TestFinalReadbackCannotReportAnAdministratorWhoLostAccess(t *testing.T) {
	f, plan := replacement(t, false)
	f.afterOp = func(op, arg string) {
		if op == "UpdateUser" && strings.HasPrefix(arg, "1 ") {
			f.users[1].GroupPKs = []PK{spk("nas_users"), spk("app")}
		}
	}
	_, err := ApplyAccountPlan(f, plan)
	wantError(t, err, "administrator read-back does not match")
}

func TestAnAccountWithoutEmailKeepsNone(t *testing.T) {
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addUser(f, 2, "alice", true, "nas_users")
	f.users[1].Email = ""
	exported, err := ExportAccount(f, "alice")
	noError(t, err)
	_, err = ApplyAccountPlan(f, mustPlan(t, accountJSON(`email=`+strconv.Quote(exported.Email))))
	noError(t, err)
	if f.users[1].Email != "" {
		t.Fatalf("email = %q", f.users[1].Email)
	}
}

func TestAPlanResumesAfterAnUncertainReply(t *testing.T) {
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	lost := true
	f.fail = func(op, _ string) error {
		if op == "CreateUser" && lost {
			lost = false
			return &SyncError{Msg: "upstream mutation outcome is uncertain", Ambiguous: true}
		}
		return nil
	}
	plan := mustPlan(t, accountJSON())
	if _, err := ApplyAccountPlan(f, plan); err == nil {
		t.Fatalf("err = %v", err)
	}
	// The lost request did create the account.
	addUser(f, 2, "alice", true)
	result, err := ApplyAccountPlan(f, plan)
	noError(t, err)
	wantJSON(t, result.Updated, `["alice"]`)
}
