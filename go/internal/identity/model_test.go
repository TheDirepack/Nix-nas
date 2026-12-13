package identity

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const (
	deviceAlice = "IIIIIII-JJJJJJJ-KKKKKKK-LLLLLLL-MMMMMMM-NNNNNNN-OOOOOOO-PPPPPPP"
	deviceBob   = "AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD-EEEEEEE-FFFFFFF-GGGGGGG-HHHHHHH"
	fixturePath = "../../../tests/fixtures/authentik-identity.json"
)

func fixtureModel(t *testing.T) IdentityModel {
	t.Helper()
	return must(FixtureModel(fixturePath))
}

func modelUser(uid string, groups []string, devices ...string) ModelUser {
	values := make([]string, len(devices))
	copy(values, devices)
	encoded, _ := json.Marshal(values)
	gs := GroupSet{}
	for _, g := range groups {
		gs[group(g)] = struct{}{}
	}
	attributes := Attributes{}
	if len(devices) > 0 {
		attributes["nasSyncthingDevices"] = encoded
	}
	return ModelUser{UID: uname(uid), Email: uid + "@example.test", DisplayName: strings.ToUpper(uid[:1]) + uid[1:],
		Groups: gs, Attrs: attributes}
}

func deviceJSON(id, name string) string { return fmt.Sprintf(`{"id": %q, "name": %q}`, id, name) }

// plan derives the desired set from model and the current use of devices.
func plan(t *testing.T, model IdentityModel, root string, uses map[DeviceID]deviceUse) (DesiredSet, []SkippedSync) {
	t.Helper()
	claims, invalid, err := syncthingClaims(model)
	noError(t, err)
	desired, conflicts, err := desiredSyncthing(claims, uses, abs(t, root))
	noError(t, err)
	return desired, append(invalid, conflicts...)
}

func usernames(users []ModelUser) []string {
	out := []string{}
	for _, u := range users {
		out = append(out, u.UID.String())
	}
	return out
}

func records(t *testing.T, usersJSON, groupsJSON string) ([]UserRecord, []GroupRecord) {
	t.Helper()
	var rawUsers, rawGroups []json.RawMessage
	noError(t, json.Unmarshal([]byte(usersJSON), &rawUsers))
	noError(t, json.Unmarshal([]byte(groupsJSON), &rawGroups))
	users, err := decodeUserList(rawUsers)
	noError(t, err)
	var groups []GroupRecord
	for _, raw := range rawGroups {
		groups = append(groups, must(decodeGroup(raw)))
	}
	return users, groups
}

func TestFixtureIsV2NativeAndExcludesDisabledUsers(t *testing.T) {
	withAbsentAuthority(t)
	model := fixtureModel(t)
	if !reflect.DeepEqual(usernames(model.Users), []string{"admin", "alice", "guest"}) {
		t.Fatalf("users = %v", usernames(model.Users))
	}
	if len(model.Administrators) != 1 || model.Administrators[0].String() != "admin" {
		t.Fatalf("administrators = %v", model.Administrators)
	}
	status := must(ModelStatus(model))
	if status.CapabilityModel != "managed-services-v2" {
		t.Fatalf("status = %+v", status)
	}
	wantJSON(t, status.SyncthingUsers, `["admin","alice"]`)
	wantJSON(t, status.RejectedUsers, `[]`)
}

func TestCapabilityReportUsesCanonicalAuthentikAssignments(t *testing.T) {
	report := CapabilityStatus(fixtureModel(t), "/identity")
	rows := map[string]UserCapabilities{}
	for _, row := range report.Users {
		rows[row.ID] = row
	}
	if report.CapabilityModel != "managed-services-v2" || report.ManagementURL != "/identity/if/user/" {
		t.Fatalf("report = %+v", report)
	}
	for uid, capability := range map[string]string{"admin": "application.grafana.admin", "alice": "application.vaultwarden.access"} {
		if _, ok := rows[uid].Capabilities[capability]; !ok {
			t.Errorf("%s lacks %s", uid, capability)
		}
	}
	if _, ok := rows["alice"].Capabilities["application.syncthing.access"]; !ok {
		t.Error("alice lacks syncthing access")
	}
	if len(rows["guest"].Capabilities) != 0 {
		t.Errorf("guest capabilities = %v", rows["guest"].Capabilities)
	}
	for uid, row := range rows {
		for _, g := range row.Groups {
			if g == "nas_allow_ai" || g == "nas_allow_syncthing" {
				t.Errorf("%s retained retired group %s", uid, g)
			}
		}
	}
	wantJSON(t, rows["guest"].Capabilities, `{}`)
}

func TestSyncthingDevicesAreAuthentikAttributesPlusV2Capability(t *testing.T) {
	withAbsentAuthority(t)
	root := t.TempDir()
	desired, _ := plan(t, fixtureModel(t), root, nil)
	if len(desired.Folders) != 2 || len(desired.Devices) != 2 {
		t.Fatalf("desired = %+v", desired)
	}
	alice := desired.Folders[FolderIDFor(uname("alice"))]
	if alice.Type != "receiveonly" || alice.PullerMaxPendingKiB != 16384 || alice.Path != filepath.Join(root, "users", "alice", "syncthing") {
		t.Fatalf("alice folder = %+v", alice)
	}
	if strings.Contains(asJSON(t, alice), "weakHash") {
		t.Fatal("retired weak hash setting reintroduced")
	}
}

func TestSyncthingAccessIsNotInferredFromOldGroups(t *testing.T) {
	withAbsentAuthority(t)
	allowed, err := modelUser("alice", []string{"nas_users", "nas_allow_syncthing"}, deviceJSON(deviceAlice, "x")).PersonalSync()
	noError(t, err)
	if allowed {
		t.Fatal("legacy group granted Syncthing access")
	}
}

func TestAnInvalidUserIsReportedWithoutStoppingOthers(t *testing.T) {
	withAbsentAuthority(t)
	groups := []string{"application.syncthing.access"}
	model := IdentityModel{Users: []ModelUser{modelUser("alice", groups, deviceJSON(deviceAlice, "Alice\x01")),
		modelUser("bob", groups, deviceJSON(deviceBob, "Bob")), modelUser("carol", groups, "not-a-device")}}
	desired, skipped := plan(t, model, "/shares", nil)
	if len(desired.Folders) != 1 || len(desired.Devices) != 1 || desired.Devices[devID(deviceBob)].Name != "Bob" {
		t.Fatalf("desired = %+v", desired)
	}
	if len(skipped) != 2 || skipped[0].User != "alice" || skipped[1].User != "carol" {
		t.Fatalf("skipped = %+v", skipped)
	}
	status := must(ModelStatus(model))
	wantJSON(t, status.SyncthingUsers, `["bob"]`)
	if !reflect.DeepEqual(status.SkippedSyncthing, skipped) {
		t.Fatalf("status = %+v", status.SkippedSyncthing)
	}
}

func TestAContestedDeviceStaysWithItsHolder(t *testing.T) {
	withAbsentAuthority(t)
	groups := []string{"application.syncthing.access"}
	model := IdentityModel{Users: []ModelUser{modelUser("alice", groups, deviceJSON(deviceAlice, "A")),
		modelUser("bob", groups, deviceJSON(deviceAlice, "B"), deviceJSON(deviceBob, "Bob"))}}
	for name, test := range map[string]struct {
		use   deviceUse
		owner string
		lost  []string
	}{
		"nobody has it":          {deviceUse{}, "", []string{"alice", "bob"}},
		"alice has it":           {deviceUse{holder: "alice"}, "A", []string{"bob"}},
		"bob has it":             {deviceUse{holder: "bob"}, "B", []string{"alice"}},
		"a former user has it":   {deviceUse{holder: "carol"}, "", []string{"alice", "bob"}},
		"an administrator added": {deviceUse{holder: "alice", foreign: true}, "", []string{"alice", "bob"}},
	} {
		desired, skipped := plan(t, model, "/shares", map[DeviceID]deviceUse{devID(deviceAlice): test.use})
		lost := []string{}
		for _, entry := range skipped {
			lost = append(lost, entry.User)
		}
		if desired.Devices[devID(deviceAlice)].Name != test.owner || !reflect.DeepEqual(lost, test.lost) {
			t.Errorf("%s: devices=%+v skipped=%+v", name, desired.Devices, skipped)
		}
		if _, ok := desired.Folders[FolderIDFor(uname("bob"))]; !ok {
			t.Errorf("%s: bob lost the folder of an uncontested device", name)
		}
		if _, ok := desired.Folders[FolderIDFor(uname("alice"))]; ok != (test.owner == "A") {
			t.Errorf("%s: alice's folder present = %v", name, ok)
		}
	}
}

func TestSyncthingPersonalFoldersAndDevicesAreDisjoint(t *testing.T) {
	withAbsentAuthority(t)
	groups := []string{"application.syncthing.access"}
	model := IdentityModel{Users: []ModelUser{
		modelUser("alice", groups, deviceJSON(deviceAlice, "Alice laptop")), modelUser("bob", groups, deviceJSON(deviceBob, "Bob laptop"))}}
	root := t.TempDir()
	desired, _ := plan(t, model, root, nil)
	alice, bob := desired.Folders[FolderIDFor(uname("alice"))], desired.Folders[FolderIDFor(uname("bob"))]
	wantJSON(t, alice.Devices, fmt.Sprintf(`[{"deviceID": %q}]`, deviceAlice))
	wantJSON(t, bob.Devices, fmt.Sprintf(`[{"deviceID": %q}]`, deviceBob))
	if bob.Path != filepath.Join(root, "users/bob/syncthing") || desired.Devices[devID(deviceAlice)].NumConnections != 1 {
		t.Fatalf("bob=%+v", bob)
	}
}

func TestUnreadableAuthorityAbortsDesiredState(t *testing.T) {
	effective := filepath.Join(t.TempDir(), "effective.json")
	writeFile(t, effective, "{not json")
	t.Setenv("NAS_V2_EFFECTIVE", effective)
	model := IdentityModel{Users: []ModelUser{modelUser("alice", []string{"application.syncthing.access"}, "bad-device-payload")}}
	if _, _, err := syncthingClaims(model); err == nil {
		t.Fatal("unreadable authority produced a desired set")
	}
}

func TestBuildModelRequiresExplicitEnabledAdmin(t *testing.T) {
	users, groups := records(t, `[{"pk": 1, "username": "alice", "is_active": true, "groups_obj": [{"name": "nas_users"}]}]`,
		`[{"pk": "users", "name": "nas_users", "users_obj": [{"pk": 1, "username": "alice"}]}]`)
	_, err := BuildModel(users, groups)
	wantError(t, err, "No enabled members of nas_admin")
}

func TestBuildModelReportsIncompatibleAccountsWithoutStoppingOthers(t *testing.T) {
	users, groups := records(t, `[
		{"pk": 1, "username": "akadmin", "is_active": true, "groups_obj": [{"name": "nas_admin"}]},
		{"pk": 2, "username": "[EMAIL]", "is_active": true, "groups_obj": [{"name": "nas_users"}]},
		{"pk": 6, "username": "bob", "is_active": true, "groups_obj": [{"name": "nas_users"}]}]`,
		`[{"pk": 4, "name": "nas_admin", "users_obj": [{"pk": 1, "username": "akadmin"}]},
		  {"pk": 5, "name": "nas_users", "users_obj": [{"pk": 2, "username": "[EMAIL]"}, {"pk": 6, "username": "bob"}]}]`)
	model, err := BuildModel(users, groups)
	noError(t, err)
	if !reflect.DeepEqual(usernames(model.Users), []string{"akadmin", "bob"}) || !reflect.DeepEqual(model.Rejected, []string{"[EMAIL]"}) {
		t.Fatalf("users=%v rejected=%v", usernames(model.Users), model.Rejected)
	}
	if len(model.Administrators) != 1 || model.Administrators[0].String() != "akadmin" {
		t.Fatalf("administrators = %v", model.Administrators)
	}
	wantJSON(t, must(ModelStatus(model)).RejectedUsers, `["[EMAIL]"]`)
}

func TestBuildModelUsesGroupSideMembershipAndDisablesInactiveUsers(t *testing.T) {
	users, groups := records(t, `[
		{"pk": 1, "username": "admin", "is_active": true, "groups": []},
		{"pk": 2, "username": "alice", "is_active": true, "groups": []},
		{"pk": 3, "username": "off", "is_active": false, "groups": ["a"]}]`,
		`[{"pk": "a", "name": "nas_admin", "users_obj": [{"pk": 1}, {"pk": 3, "username": "off"}]},
		  {"pk": "u", "name": "nas_users", "users": [2]}]`)
	model, err := BuildModel(users, groups)
	noError(t, err)
	byName := map[string]ModelUser{}
	for _, u := range model.Users {
		byName[u.UID.String()] = u
	}
	if len(model.Users) != 2 || !byName["admin"].Groups.Has(RoleAdmin()) || !byName["alice"].Groups.Has(RoleUser()) {
		t.Fatalf("users = %v", usernames(model.Users))
	}
	if !reflect.DeepEqual(model.Administrators, []Username{uname("admin")}) {
		t.Fatalf("administrators = %v", model.Administrators)
	}
}

func TestBuildModelAdministratorsExcludeDisabledAndIncompatibleAccounts(t *testing.T) {
	users, groups := records(t, `[{"pk": 2, "username": "[EMAIL]", "is_active": true, "groups_obj": [{"name": "nas_admin"}]},
		{"pk": 1, "username": "admin", "is_active": false, "groups": []}]`,
		`[{"pk": "a", "name": "nas_admin", "users_obj": [{"pk": 2, "username": "[EMAIL]"}, {"pk": 1, "username": "admin"}]}]`)
	_, err := BuildModel(users, groups)
	wantError(t, err, "No enabled members")
}

func TestCapabilityStatusMarksOnlyAdminRoleMembersAsAdministrators(t *testing.T) {
	model := IdentityModel{Users: []ModelUser{
		{UID: uname("admin"), Email: "a@x", DisplayName: "Admin", Groups: GroupSet{RoleAdmin(): {}, group("application.demo.access"): {}}},
		{UID: uname("plain"), Email: "p@x", DisplayName: "Plain", Groups: GroupSet{RoleUser(): {}}},
	}}
	rows := CapabilityStatus(model, "/identity").Users
	if !rows[0].Administrator || !rows[0].AdministratorBypass || rows[1].Administrator {
		t.Fatalf("rows = %+v", rows)
	}
	wantJSON(t, rows[0].AssignedApplicationCapabilities, `["application.demo.access"]`)
	wantJSON(t, rows[1].AssignedApplicationCapabilities, `[]`)
}

func TestUserDeviceValuesAcceptStringsObjectsAndArrays(t *testing.T) {
	cases := map[string]int{
		`{"nasSyncthingDevices": "[{\"id\": \"x\"}]"}`:        1,
		`{"nasSyncthingDevices": [{"id": "x"}, {"id": "y"}]}`: 2,
		`{"nasSyncthingDevice": {"id": "x"}}`:                 1,
		`{}`:                                                  0,
	}
	for raw, want := range cases {
		values, err := userDeviceValues(ModelUser{UID: uname("a"), Attrs: attrs(t, raw)})
		noError(t, err)
		if len(values) != want {
			t.Errorf("%s: %d values, want %d", raw, len(values), want)
		}
	}
}

func TestDesiredSyncthingSkipsUsersWithoutCapabilityOrDevices(t *testing.T) {
	withAbsentAuthority(t)
	model := IdentityModel{Users: []ModelUser{modelUser("a", []string{"nas_users"}, "bad"), modelUser("b", []string{"application.syncthing.access"})}}
	desired, _ := plan(t, model, "/shares", nil)
	if len(desired.Folders) != 0 || len(desired.Devices) != 0 {
		t.Fatalf("desired = %+v", desired)
	}
}

func TestAmbiguousGroupNamesGrantNothingAndAreReported(t *testing.T) {
	users, groups := records(t, `[
		{"pk": 1, "username": "admin", "is_active": true, "groups": ["a"]},
		{"pk": 2, "username": "mallory", "is_active": true, "groups": ["x"], "groups_obj": [{"pk": "x", "name": "x|nas_admin"}, {"pk": "y", "name": "nas_admin "}]}]`,
		`[{"pk": "a", "name": "nas_admin"}, {"pk": "x", "name": "x|nas_admin", "users": [2]}, {"pk": "y", "name": "nas_admin ", "users": [2]}]`)
	model := must(BuildModel(users, groups))
	if len(model.Users) != 2 || len(model.Users[1].Groups) != 0 || len(model.Groups) != 1 {
		t.Fatalf("model = %+v", model)
	}
	wantJSON(t, must(ModelStatus(model)).RejectedGroups, `["nas_admin ", "x|nas_admin"]`)
}

func TestEnabledAdministratorNamesCombinesUserAndGroupMembership(t *testing.T) {
	users, groups := records(t, `[
		{"pk": 1, "username": "one", "is_active": true, "groups": ["admin-pk"]},
		{"pk": 2, "username": "two", "is_active": true, "groups": []},
		{"pk": 3, "username": "off", "is_active": false, "groups": ["admin-pk"]},
		{"pk": 4, "username": "bad name", "is_active": true, "groups": ["admin-pk"]}]`,
		`[{"pk": "admin-pk", "name": "nas_admin", "users_obj": [{"pk": 2}, {"pk": 3, "username": "off"}]}]`)
	got := must(EnabledAdministratorNames(users, groups))
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	for _, name := range []string{"one", "two"} {
		if _, ok := got[uname(name)]; !ok {
			t.Errorf("%s missing", name)
		}
	}
	if len(must(EnabledAdministratorNames(users, nil))) != 0 {
		t.Fatal("administrators without an admin group")
	}
	users, groups = records(t, `[{"pk": 1, "username": "one", "is_active": true, "groups": ["admin-pk", "disabled-pk"]}]`,
		`[{"pk": "admin-pk", "name": "nas_admin"}, {"pk": "disabled-pk", "name": "nas_disabled"}]`)
	if len(must(EnabledAdministratorNames(users, groups))) != 0 {
		t.Fatal("an account marked disabled counted as administrator")
	}
}

func TestMembershipRefusesContradictoryRecords(t *testing.T) {
	for name, tc := range map[string][3]string{
		"member key names another account": {`[{"pk": 1, "username": "one", "is_active": true}, {"pk": 2, "username": "two", "is_active": true}]`,
			`[{"pk": "a", "name": "nas_admin", "users_obj": [{"pk": 1, "username": "two"}]}]`, "does not match its key"},
		"duplicate name": {`[{"pk": 1, "username": "one", "is_active": true}, {"pk": 2, "username": "one", "is_active": true}]`, `[]`, "twice"},
		"duplicate key":  {`[{"pk": 1, "username": "one", "is_active": true}, {"pk": 1, "username": "two", "is_active": true}]`, `[]`, "twice"},
	} {
		users, groups := records(t, tc[0], tc[1])
		if _, err := BuildModel(users, groups); err == nil || !strings.Contains(err.Error(), tc[2]) {
			t.Errorf("%s: model err = %v", name, err)
		}
		if _, err := EnabledAdministratorNames(users, groups); err == nil {
			t.Errorf("%s: administrators accepted", name)
		}
	}
}

func TestRolesAreTheFourBaseIdentityRoles(t *testing.T) {
	if len(Roles()) != 4 {
		t.Fatalf("roles = %v", Roles())
	}
	if !nascommon.ReservedGroups().Has(RoleAdmin().String()) {
		t.Fatal("roles drifted from nascommon")
	}
}

func TestFixtureLoaderIsStrict(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"array.json":      `[]`,
		"unknown.json":    `{"users": [], "groups": [], "extra": 1}`,
		"noactive.json":   `{"users": [{"pk": 1, "username": "a"}], "groups": []}`,
		"floatpk.json":    `{"users": [{"pk": 1.5, "username": "a", "is_active": true}], "groups": []}`,
		"boolpk.json":     `{"users": [{"pk": true, "username": "a", "is_active": true}], "groups": []}`,
		"stractive.json":  `{"users": [{"pk": 1, "username": "a", "is_active": "yes"}], "groups": []}`,
		"nousername.json": `{"users": [{"pk": 3, "is_active": true}], "groups": []}`,
	} {
		path := filepath.Join(dir, name)
		writeFile(t, path, content)
		if _, err := FixtureModel(path); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := FixtureModel(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing fixture accepted")
	}
}

func TestMalformedAuthentikRecordsAreRejectedAtTheBoundary(t *testing.T) {
	for name, raw := range map[string]string{
		"user without pk":         `{"username": "a", "is_active": true}`,
		"user with bool pk":       `{"pk": true, "username": "a", "is_active": true}`,
		"user with float flag":    `{"pk": 1, "username": "a", "is_active": 1}`,
		"user with numeric name":  `{"pk": 1, "username": 7, "is_active": true}`,
		"user with scalar groups": `{"pk": 1, "username": "a", "is_active": true, "groups": "x"}`,
	} {
		if _, err := decodeUser(json.RawMessage(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, raw := range map[string]string{
		"group without name": `{"pk": "g"}`, "group with numeric name": `{"pk": "g", "name": 5}`,
		"group with float member": `{"pk": "g", "name": "n", "users": [1.5]}`,
	} {
		if _, err := decodeGroup(json.RawMessage(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := decodeUser(json.RawMessage(`{"pk": 1, "username": "a", "is_active": true, "future_field": {"x": 1}}`)); err != nil {
		t.Errorf("an additive upstream field must be tolerated: %v", err)
	}
}

func TestUserDetailPK(t *testing.T) {
	n := int64(8)
	if got, err := (UserRecord{PK: pk(7)}).DetailPK(); err != nil || got != 7 {
		t.Errorf("pk: %d %v", got, err)
	}
	if got, err := (UserRecord{PK: spk("uuid"), NumPK: &n}).DetailPK(); err != nil || got != 8 {
		t.Errorf("num_pk: %d %v", got, err)
	}
	_, err := (UserRecord{PK: spk("uuid"), Username: "a"}).DetailPK()
	wantError(t, err, "no numeric primary key")
}
