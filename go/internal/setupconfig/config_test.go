package setupconfig

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/syncthing"
)

func decode(t testing.TB, text string) map[string]any {
	t.Helper()
	value, err := nascommon.JSONLoads(text)
	if err != nil {
		t.Fatal(err)
	}
	return value.(map[string]any)
}

func base() map[string]any {
	return map[string]any{
		"schemaVersion": json.Number("2"),
		"storage":       map[string]any{"createPool": false},
		"accounts":      []any{},
		"services":      map[string]any{},
	}
}

func with(mutate func(map[string]any)) map[string]any {
	raw := base()
	mutate(raw)
	return raw
}

func wantError(t *testing.T, err error, substring string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q", substring)
	}
	if _, ok := err.(*SetupError); !ok {
		t.Fatalf("error %T is not *SetupError: %v", err, err)
	}
	if !strings.Contains(err.Error(), substring) {
		t.Fatalf("error %q does not contain %q", err, substring)
	}
}

func TestConfigIsV2NativeAndRejectsFeatures(t *testing.T) {
	raw := decode(t, `{"schemaVersion":2,"storage":{"createPool":false},
		"accounts":[{"username":"alice","name":"Alice","email":"alice@example.test","groups":["nas_users"]}],
		"services":{"syncthing":"on-demand"},"runPreflight":true}`)
	value, err := NormalizeConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if value.SchemaVersion != 2 || !reflect.DeepEqual(value.Services, map[string]string{"syncthing": "on-demand"}) {
		t.Fatalf("unexpected config %+v", value)
	}
	if !reflect.DeepEqual(value.Accounts[0].Groups, []string{"nas_users"}) {
		t.Fatalf("groups = %v", value.Accounts[0].Groups)
	}
	if !value.RunPreflight || value.DeactivateMissingManagedAccounts {
		t.Fatalf("flags = %+v", value)
	}
	raw["features"] = map[string]any{"ai": "always"}
	_, err = NormalizeConfig(raw)
	wantError(t, err, "unknown field")
}

func TestDefaultsAndStorageAliasesAreRejected(t *testing.T) {
	value, err := NormalizeConfig(map[string]any{"storage": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(value.Storage.Devices) != 0 || value.Storage.WipeDevices || value.Storage.Ashift != 12 || value.Storage.Topology != "single" {
		t.Fatalf("storage defaults = %+v", value.Storage)
	}
	for _, key := range []string{"device", "wipeDevice"} {
		_, err := NormalizeConfig(map[string]any{"storage": map[string]any{key: "/dev/test"}})
		wantError(t, err, "unknown field")
	}
}

func TestUnknownFieldsAndSchemaAreRejected(t *testing.T) {
	_, err := NormalizeConfig(with(func(m map[string]any) { m["typo"] = true }))
	wantError(t, err, "setup configuration contains unknown field(s): typo")
	for _, schema := range []any{json.Number("1"), true, "2", nil, json.Number("3")} {
		_, err := NormalizeConfig(with(func(m map[string]any) { m["schemaVersion"] = schema }))
		wantError(t, err, "Unsupported setup schemaVersion")
	}
}

func TestAccountsContainerAndRowsAreValidated(t *testing.T) {
	_, err := NormalizeConfig(with(func(m map[string]any) { m["accounts"] = map[string]any{} }))
	wantError(t, err, "accounts must be a list")
	cases := []struct {
		raw     any
		message string
	}{
		{nil, "must be an object"},
		{map[string]any{"username": "alice", "password": "secret"}, "plaintext password"},
		{map[string]any{"username": "alice", "typo": 1}, "unknown field"},
		{map[string]any{"username": "../alice"}, "unsafe"},
		{map[string]any{"username": "akadmin"}, "bootstrap account"},
		{map[string]any{"username": "alice", "active": "yes"}, "active must be"},
		{map[string]any{"username": "alice", "name": ""}, "name must be"},
		{map[string]any{"username": "alice", "email": ""}, "email must be"},
		{map[string]any{"username": "alice", "groups": "nas_users"}, "groups must be"},
		{map[string]any{"username": "alice", "groups": []any{json.Number("1")}}, "groups must be"},
		{map[string]any{"username": "alice", "attributes": []any{}}, "attributes must be"},
		{map[string]any{"username": nil}, "username must be"},
	}
	for _, c := range cases {
		_, err := NormalizeConfig(with(func(m map[string]any) { m["accounts"] = []any{c.raw} }))
		wantError(t, err, c.message)
	}
}

func TestAccountConfigAcceptsOnlyBaseIdentityRoles(t *testing.T) {
	for _, group := range []string{"nas_allow_files", "nas_deny_ai", "application.copyparty.files", "application.demo.access", "custom"} {
		_, err := NormalizeAccount(map[string]any{"username": "alice", "groups": []any{group}}, 0)
		wantError(t, err, "non-role group")
	}
}

func TestAccountRoleRules(t *testing.T) {
	_, err := NormalizeAccount(map[string]any{"username": "alice", "active": false, "groups": []any{nascommon.AdminGroup}}, 0)
	wantError(t, err, "cannot disable")
	disabled, err := NormalizeAccount(map[string]any{
		"username": "alice", "active": false, "groups": []any{nascommon.UserGroup, nascommon.DisabledGroup},
	}, 0)
	if err != nil || !reflect.DeepEqual(disabled.Groups, []string{nascommon.DisabledGroup}) || disabled.Active {
		t.Fatalf("disabled account = %+v err=%v", disabled, err)
	}
	collapsed, err := NormalizeAccount(map[string]any{"username": "alice", "active": false, "groups": []any{"nas_users"}}, 0)
	if err != nil || !reflect.DeepEqual(collapsed.Groups, []string{"nas_disabled"}) {
		t.Fatalf("collapsed = %+v err=%v", collapsed, err)
	}
	guest, err := NormalizeAccount(map[string]any{"username": "guest", "groups": []any{nascommon.GuestGroup}}, 0)
	if err != nil || !reflect.DeepEqual(guest.Groups, []string{nascommon.GuestGroup}) {
		t.Fatalf("guest = %+v err=%v", guest, err)
	}
	revived, err := NormalizeAccount(map[string]any{"username": "alice", "groups": []any{nascommon.DisabledGroup}}, 0)
	if err != nil || !reflect.DeepEqual(revived.Groups, []string{nascommon.UserGroup}) {
		t.Fatalf("revived = %+v err=%v", revived, err)
	}
	defaults, err := NormalizeAccount(map[string]any{"username": " alice "}, 3)
	if err != nil || defaults.Username != "alice" || defaults.Name != "alice" || defaults.Email != "alice@invalid.local" ||
		!defaults.Active || !reflect.DeepEqual(defaults.Groups, []string{nascommon.UserGroup}) || defaults.PasswordFile != nil {
		t.Fatalf("defaults = %+v err=%v", defaults, err)
	}
}

func TestPasswordFileMustBeAbsolute(t *testing.T) {
	_, err := NormalizeAccount(map[string]any{"username": "alice", "passwordFile": "relative"}, 0)
	wantError(t, err, "absolute path")
	_, err = NormalizeAccount(map[string]any{"username": "alice", "passwordFile": " "}, 0)
	wantError(t, err, "passwordFile must be a non-empty string")
	account, err := NormalizeAccount(map[string]any{"username": "alice", "passwordFile": " /run/secret "}, 0)
	if err != nil || account.PasswordFile == nil || *account.PasswordFile != "/run/secret" {
		t.Fatalf("account = %+v err=%v", account, err)
	}
}

func TestSyncthingAttributesAreCanonicalizedAndConflictsRejected(t *testing.T) {
	device := "IIIIIII-JJJJJJJ-KKKKKKK-LLLLLLL-MMMMMMM-NNNNNNN-OOOOOOO-PPPPPPP"
	value, err := NormalizeAccount(map[string]any{
		"username":   "alice",
		"attributes": map[string]any{"nasSyncthingDevice": map[string]any{"id": device}},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := value.Attributes["nasSyncthingDevice"]; ok {
		t.Fatal("singular attribute must be removed")
	}
	devices, ok := value.Attributes["nasSyncthingDevices"].([]syncthing.Device)
	if !ok || len(devices) != 1 || devices[0].DeviceID != device {
		t.Fatalf("devices = %#v", value.Attributes["nasSyncthingDevices"])
	}
	_, err = NormalizeAccount(map[string]any{
		"username":   "alice",
		"attributes": map[string]any{"nasSyncthingDevices": []any{}, "nasSyncthingDevice": []any{}},
	}, 0)
	wantError(t, err, "must not define both")
	_, err = NormalizeAccount(map[string]any{
		"username": "alice", "attributes": map[string]any{"nasSyncthingDevices": []any{nil}},
	}, 0)
	wantError(t, err, "invalid Syncthing devices")
	_, err = NormalizeAccount(map[string]any{
		"username": "alice", "attributes": map[string]any{"nasSyncthingDevice": map[string]any{"name": "Laptop"}},
	}, 0)
	wantError(t, err, "Device ID is required")
	attrs := map[string]any{"other": "kept"}
	value, err = NormalizeAccount(map[string]any{"username": "alice", "attributes": attrs}, 0)
	if err != nil || value.Attributes["other"] != "kept" {
		t.Fatalf("attributes = %v err=%v", value.Attributes, err)
	}
	value.Attributes["mutated"] = true
	if _, leaked := attrs["mutated"]; leaked {
		t.Fatal("attributes must be copied")
	}
}

func TestDuplicateAccountsAreRejected(t *testing.T) {
	_, err := NormalizeConfig(with(func(m map[string]any) {
		m["accounts"] = []any{map[string]any{"username": "alice"}, map[string]any{"username": "alice"}}
	}))
	wantError(t, err, "Duplicate setup accounts: alice")
}

func storageConfig(storage any) map[string]any {
	return with(func(m map[string]any) { m["storage"] = storage })
}

func TestStorageMustBeAnObjectWithKnownFieldsOnly(t *testing.T) {
	_, err := NormalizeConfig(storageConfig([]any{}))
	wantError(t, err, "storage must be an object")
	_, err = NormalizeConfig(storageConfig(map[string]any{"typo": true}))
	wantError(t, err, "storage contains unknown field")
}

func TestStorageDeviceFieldsAndTypesAreClosed(t *testing.T) {
	cases := []struct {
		storage map[string]any
		message string
	}{
		{map[string]any{"device": "/dev/a", "devices": []any{"/dev/b"}}, "unknown field"},
		{map[string]any{"devices": "/dev/a"}, "must be a list"},
		{map[string]any{"devices": []any{json.Number("1")}}, "must be a list"},
		{map[string]any{"devices": []any{"  "}}, "devices[0] must be a non-empty string"},
		{map[string]any{"devices": []any{"relative"}}, "absolute /dev path"},
		{map[string]any{"devices": []any{"/dev/../tmp/x"}}, "parent-directory traversal"},
		{map[string]any{"devices": []any{"/dev/a", "/dev/a"}}, "Duplicate storage devices"},
		{map[string]any{"devices": []any{"/dev/a", " /dev/a"}}, "Duplicate storage devices"},
		{map[string]any{"createPool": true, "devices": []any{"/dev/a", "/dev/a"}, "topology": "mirror"}, "Duplicate storage devices"},
	}
	for _, c := range cases {
		_, err := NormalizeConfig(storageConfig(c.storage))
		wantError(t, err, c.message)
	}
}

func TestStorageTopologyWipeAndAshiftValidation(t *testing.T) {
	cases := []struct {
		storage map[string]any
		message string
	}{
		{map[string]any{"topology": "weird"}, "topology must be one of: mirror, raidz1, raidz2, raidz3, single, stripe"},
		{map[string]any{"topology": nil}, "topology must be a non-empty string"},
		{map[string]any{"wipeDevice": true, "wipeDevices": true}, "unknown field"},
		{map[string]any{"wipeDevices": "yes"}, "must be true or false"},
		{map[string]any{"createPool": 1}, "must be true or false"},
		{map[string]any{"ashift": true}, "integer from 9 through 16"},
		{map[string]any{"ashift": json.Number("12.0")}, "integer from 9 through 16"},
		{map[string]any{"ashift": "12"}, "integer from 9 through 16"},
		{map[string]any{"ashift": nil}, "integer from 9 through 16"},
		{map[string]any{"ashift": json.Number("8")}, "integer from 9 through 16"},
		{map[string]any{"ashift": json.Number("17")}, "integer from 9 through 16"},
		{map[string]any{"ashift": json.Number("99999999999999999999")}, "integer from 9 through 16"},
	}
	for _, c := range cases {
		_, err := NormalizeConfig(storageConfig(c.storage))
		wantError(t, err, c.message)
	}
	for _, n := range []string{"9", "16"} {
		value, err := NormalizeConfig(storageConfig(map[string]any{"ashift": json.Number(n)}))
		if err != nil || value.Storage.Ashift < 9 {
			t.Fatalf("ashift %s: %+v %v", n, value, err)
		}
	}
}

func TestStorageTopologyMinimumsAndNonCreateOptions(t *testing.T) {
	devices := []any{"/dev/a", "/dev/b", "/dev/c", "/dev/d", "/dev/e"}
	minimums := []struct {
		topology string
		count    int
		required int
	}{
		{"single", 0, 1}, {"stripe", 1, 2}, {"mirror", 1, 2},
		{"raidz1", 2, 3}, {"raidz2", 3, 4}, {"raidz3", 4, 5},
	}
	for _, c := range minimums {
		_, err := NormalizeConfig(storageConfig(map[string]any{"createPool": true, "topology": c.topology, "devices": devices[:c.count]}))
		wantError(t, err, "requires at least "+string(rune('0'+c.required)))
		value, err := NormalizeConfig(storageConfig(map[string]any{"createPool": true, "topology": c.topology, "devices": devices[:max(c.required, 1)]}))
		if c.topology == "single" {
			if err != nil || len(value.Storage.Devices) != 1 {
				t.Fatalf("single: %+v %v", value, err)
			}
		} else if err != nil || !value.Storage.CreatePool {
			t.Fatalf("%s at minimum: %+v %v", c.topology, value, err)
		}
	}
	_, err := NormalizeConfig(storageConfig(map[string]any{"createPool": true, "topology": "single", "devices": []any{"/dev/a", "/dev/b"}}))
	wantError(t, err, "exactly one device")
	for _, storage := range []map[string]any{{"devices": []any{"/dev/a"}}, {"wipeDevices": true}} {
		_, err := NormalizeConfig(storageConfig(storage))
		wantError(t, err, "require storage.createPool")
	}
	_, err = NormalizeConfig(storageConfig(map[string]any{"device": "/dev/a", "createPool": true, "wipeDevice": true}))
	wantError(t, err, "unknown field")
}

func TestServicesContainerIdsAndModesAreClosed(t *testing.T) {
	cases := []struct {
		services any
		message  string
	}{
		{[]any{}, "services must be an object"},
		{map[string]any{" ": "always"}, "service id"},
		{map[string]any{"demo": "sometimes"}, "must be one of: always, off, on-demand"},
		{map[string]any{"syncthing": "sometimes"}, "always, off, on-demand"},
		{map[string]any{"demo": nil}, "services.demo must be a non-empty string"},
		{map[string]any{"demo": json.Number("1")}, "services.demo must be a non-empty string"},
	}
	for _, c := range cases {
		_, err := NormalizeConfig(with(func(m map[string]any) { m["services"] = c.services }))
		wantError(t, err, c.message)
	}
	value, err := NormalizeConfig(with(func(m map[string]any) {
		m["services"] = map[string]any{" demo ": " on-demand ", "b": "off", "c": "always"}
	}))
	if err != nil || !reflect.DeepEqual(value.Services, map[string]string{"demo": "on-demand", "b": "off", "c": "always"}) {
		t.Fatalf("services = %v err=%v", value.Services, err)
	}
}

func TestTopLevelBooleansAreValidated(t *testing.T) {
	for _, key := range []string{"deactivateMissingManagedAccounts", "runPreflight"} {
		_, err := NormalizeConfig(with(func(m map[string]any) { m[key] = "yes" }))
		wantError(t, err, "must be true or false")
	}
	value, err := NormalizeConfig(with(func(m map[string]any) {
		m["deactivateMissingManagedAccounts"] = true
		m["runPreflight"] = false
	}))
	if err != nil || !value.DeactivateMissingManagedAccounts || value.RunPreflight {
		t.Fatalf("flags = %+v err=%v", value, err)
	}
}

func TestSetupUsernameAndDevicePayloadsFailClosed(t *testing.T) {
	text := []string{
		"' OR '1'='1", "'; DROP TABLE users; --", "; id", "$(id)", "`id`", "| cat /etc/shadow",
		"&& touch /tmp/nas-injection", "\n/bin/sh -c id", "${IFS}id", "--help;touch /tmp/nas-injection",
		"<script>x</script>", "../etc/shadow", "/etc/passwd", "..\\..\\Windows\\System32", "%2e%2e/%2e%2e/etc/passwd",
		"..\x00/etc/passwd", "nas_admin\r\nX-Injected: yes", "nas_admin\x00nas_disabled", "nas_admin\x7fnas_users",
		"nas_admin\t,nas_users", "{{7*7}}", "http://127.0.0.1@evil.invalid/", "\u202eadmin", "ＡＤＭＩＮ", "admiń",
		strings.Repeat("🧪", 512),
	}
	for _, payload := range text {
		if _, err := NormalizeAccount(map[string]any{"username": payload}, 0); err == nil {
			t.Errorf("username %q accepted", payload)
		}
		_, err := NormalizeConfig(map[string]any{
			"schemaVersion": json.Number("2"),
			"storage":       map[string]any{"createPool": true, "devices": []any{payload}},
		})
		if err == nil {
			t.Errorf("device %q accepted", payload)
		}
	}
}

func TestParseConfigDecodesAndRejectsNonObjects(t *testing.T) {
	value, err := ParseConfig(`{"schemaVersion":2,"storage":{"createPool":false},"accounts":[],"services":{}}`)
	if err != nil || value.SchemaVersion != 2 {
		t.Fatalf("value=%+v err=%v", value, err)
	}
	encoded, err := json.Marshal(value)
	if err != nil || !strings.Contains(string(encoded), `"schemaVersion":2`) {
		t.Fatalf("encoded = %s err=%v", encoded, err)
	}
	for _, text := range []string{"not json", "[]", "null", `{"a":1} x`} {
		if _, err := ParseConfig(text); err == nil {
			t.Errorf("%q accepted", text)
		}
	}
}

func FuzzNormalizeConfigAccounts(f *testing.F) {
	for _, seed := range []string{
		`[{"username":"alice"}]`, `[{"username":"../escape"}]`, `{}`, `[null]`, `[{"username":"a","groups":["nas_users"]}]`,
		`[{"username":"alice","attributes":{"nasSyncthingDevices":[null]}}]`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, accounts string) {
		value, err := nascommon.JSONLoads(accounts)
		if err != nil {
			return
		}
		raw := base()
		raw["accounts"] = value
		config, err := NormalizeConfig(raw)
		if err != nil {
			if _, ok := err.(*SetupError); !ok {
				t.Fatalf("unexpected error type %T: %v", err, err)
			}
			return
		}
		for _, account := range config.Accounts {
			if _, err := syncthing.ValidateUsername(account.Username); err != nil {
				t.Fatalf("accepted unsafe username %q", account.Username)
			}
		}
	})
}
