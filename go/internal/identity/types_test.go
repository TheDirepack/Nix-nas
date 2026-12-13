package identity

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

func FuzzUsernamePreservesSafeIdentifiers(f *testing.F) {
	for _, name := range []string{"alice", "A1", "a.b-c_d", "../escape", "alice\n", "", strings.Repeat("a", 65)} {
		f.Add(name)
	}
	safe := regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$`)
	f.Fuzz(func(t *testing.T, name string) {
		username, err := NewUsername(name)
		if err == nil && (username.String() != name || !safe.MatchString(username.String())) {
			t.Fatalf("unsafe or changed username %q accepted as %q", name, username.String())
		}
	})
}

func TestUsernameRejectsUnsafeNames(t *testing.T) {
	for _, name := range []string{"../escape", "", "-lead", strings.Repeat("a", 65), "a b", "a/b", "alice\n", "alice\x00", "[EMAIL]", "al ice"} {
		if _, err := NewUsername(name); err == nil || !strings.Contains(err.Error(), "not safe") {
			t.Errorf("%q: err = %v", name, err)
		}
	}
	for _, name := range []string{"alice", "a.b-c_d", "A1", strings.Repeat("a", 64)} {
		if _, err := NewUsername(name); err != nil {
			t.Errorf("%q rejected: %v", name, err)
		}
	}
}

func TestGroupNameValidation(t *testing.T) {
	for _, bad := range []string{"", "a\nb", "a\x7fb", strings.Repeat("g", 1025), "\xff",
		"x|nas_admin", "staff, nas_admin", " nas_admin", "nas_admin ", "\u00a0nas_admin"} {
		if _, err := NewGroupName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := NewGroupName("application.demo.access"); err != nil {
		t.Fatal(err)
	}
}

func TestPKAcceptsOnlyIntegersAndStrings(t *testing.T) {
	var ok PK
	noError(t, json.Unmarshal([]byte(`7`), &ok))
	if n, isInt := ok.Int(); !isInt || n != 7 || ok.String() != "7" {
		t.Fatalf("pk = %+v", ok)
	}
	noError(t, json.Unmarshal([]byte(`"uuid-1"`), &ok))
	if _, isInt := ok.Int(); isInt || ok.String() != "uuid-1" {
		t.Fatalf("pk = %+v", ok)
	}
	for _, bad := range []string{`true`, `1.5`, `2.0`, `null`, `[]`, `{}`, `""`, `"a\nb"`, `"."`, `".."`, `"a/b"`, `"a?b"`, `"a%2fb"`} {
		var pk PK
		if err := json.Unmarshal([]byte(bad), &pk); err == nil {
			t.Errorf("%s accepted as %+v", bad, pk)
		}
	}
	encoded, _ := json.Marshal([]PK{pk(3), spk("x")})
	if string(encoded) != `[3,"x"]` {
		t.Fatalf("encoded = %s", encoded)
	}
}

func TestDeviceAndFolderIDsAreValidated(t *testing.T) {
	if _, err := NewDeviceID(deviceAlice); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "alice", strings.ToLower(deviceAlice), deviceAlice + "-X"} {
		if _, err := NewDeviceID(bad); err == nil {
			t.Errorf("device ID %q accepted", bad)
		}
	}
	if FolderIDFor(uname("alice")).String() != "nas-alice-backup" {
		t.Fatal("folder ID derivation changed")
	}
	for _, bad := range []string{"alice", "nas--backup", "nas-a b-backup", "folder"} {
		if _, err := NewFolderID(bad); err == nil {
			t.Errorf("folder ID %q accepted", bad)
		}
	}
	var device DeviceID
	if err := json.Unmarshal([]byte(`"nope"`), &device); err == nil {
		t.Error("device decoded without validation")
	}
}

func TestPublicHostValidation(t *testing.T) {
	for _, good := range []string{"nas.local", "nas-test.local:8443", "10.0.0.1:1", "a:65535"} {
		if _, err := NewPublicHost(good); err != nil {
			t.Errorf("%q rejected: %v", good, err)
		}
	}
	for _, bad := range []string{"https://not-a-host", "not valid", "", "nas.local:0", "nas.local:70000", "nas.local:", "a b", "nas.local/x"} {
		_, err := NewPublicHost(bad)
		wantError(t, err, "NAS_PUBLIC_HOST")
	}
}

func TestPasswordValidation(t *testing.T) {
	for _, bad := range []string{"", "a\nb", "a\rb", "a\x00b", "a\tb", "\xff", strings.Repeat("p", 4097)} {
		_, err := newPassword(bad)
		wantError(t, err, "exactly one non-empty line")
	}
	if _, err := newPassword("with spaces"); err != nil {
		t.Errorf("a password may contain spaces: %v", err)
	}
}

func TestAttributesEqualityIgnoresFormattingNotValues(t *testing.T) {
	a := attrs(t, `{"x": {"a": 1, "b": [1, 2]}, "y": "s"}`)
	b := attrs(t, `{"y": "s", "x": { "b": [1,2], "a": 1 }}`)
	if !a.Equal(b) {
		t.Fatal("equal attributes compared different")
	}
	if a.Equal(attrs(t, `{"x": {"a": 1, "b": [1, 3]}, "y": "s"}`)) || a.Equal(attrs(t, `{"x": {"a": 1, "b": [1, 2]}}`)) {
		t.Fatal("different attributes compared equal")
	}
	if !a.Includes(attrs(t, `{"y": "s"}`)) || a.Includes(attrs(t, `{"y": "t"}`)) || a.Includes(attrs(t, `{"z": 1}`)) {
		t.Fatal("Includes is wrong")
	}
	if attrs(t, `{"n": 1}`).Equal(attrs(t, `{"n": 1.5}`)) {
		t.Fatal("distinct numbers compared equal")
	}
}

func TestStrictDecodingRejectsUnknownFieldsAndTrailingData(t *testing.T) {
	var out struct {
		A int `json:"a"`
	}
	if err := decodeStrict([]byte(`{"a": 1, "b": 2}`), &out); err == nil {
		t.Error("unknown field accepted")
	}
	if err := decodeStrict([]byte(`{"a": 1} {}`), &out); err == nil {
		t.Error("trailing data accepted")
	}
	for _, trailing := range []string{`{"a": 1}}`, `{"a": 1}]`, `{"a": 1} x`} {
		if decodeStrict([]byte(trailing), &out) == nil || decodeLenient([]byte(trailing), &out) == nil {
			t.Errorf("%s accepted", trailing)
		}
	}
	if err := decodeStrict([]byte(`{"a": 1.5}`), &out); err == nil {
		t.Error("float accepted for an integer")
	}
	if err := decodeLenient([]byte(`{"a": 1, "b": 2}`), &out); err != nil {
		t.Errorf("lenient decode rejected an upstream extra field: %v", err)
	}
}
