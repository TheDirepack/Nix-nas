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
	safe := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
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
	for _, bad := range []string{"", "a\nb", "a\x7fb", strings.Repeat("g", 257), "\xff"} {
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
	for _, bad := range []string{`true`, `1.5`, `2.0`, `null`, `[]`, `{}`, `""`, `"a\nb"`} {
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

func TestPublicHostAndBaseURLValidation(t *testing.T) {
	for _, good := range []string{"nas.local", "nas-test.local:8443", "10.0.0.1:1", "a:65535"} {
		if _, err := NewPublicHost(good); err != nil {
			t.Errorf("%q rejected: %v", good, err)
		}
	}
	for _, bad := range []string{"https://not-a-host", "not valid", "", "nas.local:0", "nas.local:70000", "nas.local:", "a b", "nas.local/x"} {
		_, err := NewPublicHost(bad)
		wantError(t, err, "NAS_PUBLIC_HOST")
	}
	for _, good := range []string{"http://127.0.0.1:1021/identity", "https://nas.example/"} {
		if _, err := NewBaseURL(good); err != nil {
			t.Errorf("%q rejected: %v", good, err)
		}
	}
	for _, bad := range []string{"", "ftp://x", "http://", "http://u:p@host", "http://host?x=1", "http://host#f", "host:80", "http://host\n"} {
		if _, err := NewBaseURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	base, _ := NewBaseURL("http://127.0.0.1:1021/identity///")
	if base.String() != "http://127.0.0.1:1021/identity" {
		t.Fatalf("base = %s", base)
	}
}

func TestSecretsRedactUnderEveryFormattingPath(t *testing.T) {
	token, err := NewToken("tok-1234567890")
	noError(t, err)
	password, err := NewPassword("pass phrase")
	noError(t, err)
	key, err := NewAPIKey("apikey123")
	noError(t, err)
	for _, secret := range []any{token, password, key, &token} {
		for _, rendered := range []string{asJSON(t, secret), strings.TrimSpace(formatAll(secret))} {
			if strings.Contains(rendered, "tok-1234567890") || strings.Contains(rendered, "pass phrase") || strings.Contains(rendered, "apikey123") {
				t.Errorf("secret leaked: %s", rendered)
			}
		}
	}
	if token.Reveal() != "tok-1234567890" || password.Reveal() != "pass phrase" || key.Reveal() != "apikey123" {
		t.Fatal("Reveal lost the value")
	}
}

func formatAll(v any) string {
	return strings.Join([]string{sprint("%v", v), sprint("%+v", v), sprint("%#v", v), sprint("%s", v)}, " ")
}

func TestSecretValidation(t *testing.T) {
	for _, bad := range []string{"", "a b", "a\nb", "a\tb", strings.Repeat("a", 4097), "\xff"} {
		if _, err := NewToken(bad); err == nil {
			t.Errorf("token %q accepted", bad)
		}
		if _, err := NewAPIKey(bad); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
	for _, bad := range []string{"", "a\nb", "a\rb", "a\x00b", strings.Repeat("p", 4097)} {
		_, err := NewPassword(bad)
		wantError(t, err, "exactly one non-empty line")
	}
	if _, err := NewPassword("with spaces and tabs\t"); err != nil {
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
	if err := decodeStrict([]byte(`{"a": 1.5}`), &out); err == nil {
		t.Error("float accepted for an integer")
	}
	if err := decodeLenient([]byte(`{"a": 1, "b": 2}`), &out); err != nil {
		t.Errorf("lenient decode rejected an upstream extra field: %v", err)
	}
}
