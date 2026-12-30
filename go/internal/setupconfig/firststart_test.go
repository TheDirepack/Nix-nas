package setupconfig

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func validRequest() map[string]any {
	return map[string]any{
		"schemaVersion":           1,
		"jobId":                   strings.Repeat("a", 24),
		"config":                  "/etc/nas-control/setup.json",
		"planDigest":              strings.Repeat("c", 64),
		"devices":                 []any{"/dev/disk/by-id/example"},
		"allowDestructiveStorage": false,
		"encryptStorage":          true,
	}
}

func encode(t testing.TB, v any) string {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func changed(field string, value any) map[string]any {
	request := validRequest()
	if value == missing {
		delete(request, field)
	} else {
		request[field] = value
	}
	return request
}

var missing = new(int)

func TestValidRequestKeepsExactAuthorizedFields(t *testing.T) {
	got, err := ParseFirstStartRequest(encode(t, validRequest()))
	if err != nil {
		t.Fatal(err)
	}
	want := &FirstStartRequest{
		JobID:  strings.Repeat("a", 24),
		Config: "/etc/nas-control/setup.json", PlanDigest: strings.Repeat("c", 64),
		Devices: []string{"/dev/disk/by-id/example"}, EncryptStorage: true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

func TestRequestRejectsMissingExtraOrIncorrectFields(t *testing.T) {
	extra := validRequest()
	extra["unexpected"] = true
	cases := []map[string]any{
		changed("jobId", missing), extra,
		changed("schemaVersion", 2), changed("schemaVersion", true), changed("schemaVersion", "1"), changed("schemaVersion", 1.5),
		changed("jobId", "wrong"), changed("jobId", "../escape"), changed("jobId", strings.Repeat("a", 25)),
		changed("jobId", strings.Repeat("A", 24)), changed("jobId", nil),
		changed("jobId", strings.Repeat("a", 24)+"\n"),
		changed("config", "../relative.json"), changed("config", "relative.json"), changed("config", 5),
		changed("planDigest", "wrong"), changed("planDigest", strings.Repeat("c", 63)),
		changed("devices", []any{"dev", "dev"}), changed("devices", []any{""}), changed("devices", []any{1}),
		changed("devices", "dev"), changed("devices", nil),
		changed("allowDestructiveStorage", 1), changed("encryptStorage", "false"),
		changed("encryptStorage", "true"), changed("encryptStorage", nil),
	}
	for _, c := range cases {
		if _, err := ParseFirstStartRequest(encode(t, c)); err == nil {
			t.Errorf("accepted %v", c)
		} else if _, ok := err.(*SetupError); !ok {
			t.Errorf("%T", err)
		}
	}
}

func TestRequestMessagesNameTheFailingField(t *testing.T) {
	for field, want := range map[string]string{
		"config": "configuration path", "planDigest": "plan digest", "jobId": "identifier",
		"devices": "devices", "encryptStorage": "confirmation flags",
	} {
		_, err := ParseFirstStartRequest(encode(t, changed(field, 3)))
		wantError(t, err, want)
	}
}

func TestBadJSONAndNonMappingRequestsAreRejected(t *testing.T) {
	for _, text := range []string{"not-json", "[]", "null", "", `{"schemaVersion":1} trailing`} {
		if _, err := ParseFirstStartRequest(text); err == nil {
			t.Errorf("%q accepted", text)
		}
	}
}

func goodAdmin() map[string]any {
	return map[string]any{
		"username": "nasadmin", "name": "Administrator",
		"email": "admin@example.test", "password": "long-enough-password",
	}
}

func secretsPayload(t testing.TB, keepass any, admin any) []byte {
	t.Helper()
	return []byte(encode(t, map[string]any{"keepass": keepass, "administrator": admin}))
}

func TestSecretContractEnforcesAdministratorPolicy(t *testing.T) {
	for _, c := range []struct {
		field string
		value any
	}{
		{"username", "akadmin"}, {"username", "../root"}, {"username", "Upper"}, {"username", strings.Repeat("a", 33)},
		{"email", "invalid"}, {"email", "a@b"}, {"email", "a@.b"}, {"email", "a@b."}, {"email", "a b@c.d"},
		{"email", "a@b@c.d"}, {"email", "@b.c"}, {"email", "a@b .c"},
		{"password", "short"}, {"password", "administrator:password"}, {"password", "line\nbreak-password"},
		{"name", ""}, {"name", "   "}, {"name", "\u00a0"}, {"name", "x\x00y"}, {"name", 5}, {"name", strings.Repeat("n", 257)},
		{"password", strings.Repeat("p", 4097)},
	} {
		admin := goodAdmin()
		admin[c.field] = c.value
		if _, err := ParseFirstStartSecrets(secretsPayload(t, "database-password-ok", admin)); err == nil {
			t.Errorf("%s=%v accepted", c.field, c.value)
		}
	}
	for _, email := range []string{"a@b.c", "first.last@example.test", "x@y.z.w"} {
		admin := goodAdmin()
		admin["email"] = email
		if _, err := ParseFirstStartSecrets(secretsPayload(t, "valid keepass passphrase", admin)); err != nil {
			t.Errorf("email %q rejected: %v", email, err)
		}
	}
}

func TestAdministratorPasswordNeedsDistinctCharacters(t *testing.T) {
	for password, accepted := range map[string]bool{
		"aaaaaaaaaaaaaaaa": false,
		"abcdeabcdeabcde":  false,
		"ééééééééééééé":    false,
		"abcdefabcdef":     true,
		"äöüßéàäöüßéà":     true,
		"AaBbCcAaBbCc":     true,
	} {
		admin := goodAdmin()
		admin["password"] = password
		// The payload itself is accepted: a resumed run sends the same one.
		got, err := ParseFirstStartSecrets(secretsPayload(t, "valid keepass passphrase", admin))
		if err != nil {
			t.Fatalf("%q: %v", password, err)
		}
		err = got.Administrator.CheckFreshPassword()
		if accepted && err != nil {
			t.Errorf("%q rejected: %v", password, err)
		}
		if !accepted {
			wantError(t, err, "at least 6 different characters")
		}
	}
}

func TestSecretsAcceptValidPayloadAndWrapSecrets(t *testing.T) {
	admin := map[string]any{"username": "admin", "name": "Administrator", "email": "admin@example.test", "password": "long-enough-password"}
	got, err := ParseFirstStartSecrets(secretsPayload(t, "valid keepass passphrase", admin))
	if err != nil {
		t.Fatal(err)
	}
	if !got.Administrator.Password.Equal(sec("long-enough-password")) ||
		got.Administrator.Username != "admin" || got.Administrator.Name != "Administrator" ||
		got.Administrator.Email != "admin@example.test" {
		t.Fatalf("unexpected result %+v", got.Administrator)
	}
	for _, rendered := range []string{encode(t, got.Administrator), strings.TrimSpace(strings.Join([]string{
		got.Administrator.Password.String(),
	}, ""))} {
		if strings.Contains(rendered, "long-enough-password") {
			t.Fatalf("password leaked in %s", rendered)
		}
	}
}

// The longest payload that the field rules accept, with every character of the
// values written as two \u escapes, stays below the size limit.
func TestSecretsSizeLimitHoldsTheLongestFields(t *testing.T) {
	escaped := func(count int) string { return strings.Repeat(`\ud83d\ude00`, count) }
	password := "abcdefghijkl" + escaped(4096-12)
	payload := `{"keepass":"mnopqr` + escaped(4096-6) + `","administrator":{"username":"` + strings.Repeat(`\u0061`, 32) +
		`","name":"` + escaped(256) + `","email":"a@b.` + escaped(320-4) + `","password":"` + password + `"}}`
	got, err := ParseFirstStartSecrets([]byte(payload))
	if err != nil {
		t.Fatalf("%d bytes: %v", len(payload), err)
	}
	got.KeePass.Password().Destroy()
	got.Administrator.Password.Destroy()

	padded := payload + strings.Repeat(" ", MaxFirstStartSecretBytes-len(payload)+1)
	_, err = ParseFirstStartSecrets([]byte(padded))
	wantError(t, err, "exceeds its size limit")
}

func TestSecretsRejectShapeAndPasswordFailures(t *testing.T) {
	admin := goodAdmin()
	admin["username"] = "admin"
	for _, weak := range []string{"valid-secret", "aaaaaaaaaaaaaaaaaaaa", strings.ToUpper(admin["password"].(string))} {
		_, err := ParseFirstStartSecrets(secretsPayload(t, weak, admin))
		wantError(t, err, "KeePass database password must")
	}
	for _, payload := range []map[string]any{
		{"keepass": nil, "administrator": admin},
		{"keepass": "", "administrator": admin},
		{"keepass": 7, "administrator": admin},
		{"keepass": "valid keepass passphrase", "administrator": map[string]any{"username": "admin"}},
		{"keepass": "valid keepass passphrase", "administrator": map[string]any{}},
		{"keepass": "valid keepass passphrase", "administrator": "admin"},
		{"keepass": "valid keepass passphrase", "administrator": admin, "unknown": 1},
		{"keepass": "valid keepass passphrase"},
		{"administrator": admin},
		{"keepass": "line\nbreak passphrase!", "administrator": admin},
		{"keepass": "nul\x00 passphrase long!", "administrator": admin},
		{"keepass": strings.Repeat("k", 4097), "administrator": admin},
	} {
		if _, err := ParseFirstStartSecrets([]byte(encode(t, payload))); err == nil {
			t.Errorf("accepted %v", payload)
		}
	}
	for _, text := range []string{"[]", "null", "not json", "", `"x"`} {
		_, err := ParseFirstStartSecrets([]byte(text))
		wantError(t, err, "First-start secret payload")
	}
}
