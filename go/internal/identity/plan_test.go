package identity

import (
	"strings"
	"testing"
)

func planWith(accounts string, extra ...string) string {
	body := `{"schemaVersion": 1, "accounts": [` + accounts + `], "deactivateMissingManagedAccounts": false`
	for _, field := range extra {
		body += ", " + field
	}
	return body + `}`
}

func accountJSON(fields ...string) string {
	base := map[string]string{"username": `"alice"`, "name": `"Alice"`, "email": `"alice@example.test"`,
		"active": `true`, "groups": `["nas_users"]`, "attributes": `{}`}
	for _, f := range fields {
		key, value, _ := strings.Cut(f, "=")
		if value == "" {
			delete(base, key)
		} else {
			base[key] = value
		}
	}
	var parts []string
	for key, value := range base {
		parts = append(parts, `"`+key+`": `+value)
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func TestParseAccountPlanAcceptsAWellFormedPlan(t *testing.T) {
	plan, err := ParseAccountPlan([]byte(planWith(accountJSON())))
	noError(t, err)
	account := plan.Accounts[0]
	if account.Username != uname("alice") || account.Name != "Alice" || !account.Active || !account.Roles.Has(RoleUser()) ||
		account.Password != nil || plan.DeactivateMissing {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestParseAccountPlanRejectsLooseInput(t *testing.T) {
	cases := map[string]string{
		"not an object":            `[]`,
		"unknown plan field":       planWith(accountJSON(), `"extra": 1`),
		"missing schema version":   `{"accounts": [], "deactivateMissingManagedAccounts": false}`,
		"float schema version":     `{"schemaVersion": 1.0, "accounts": [], "deactivateMissingManagedAccounts": false}`,
		"schema version 2":         `{"schemaVersion": 2, "accounts": [], "deactivateMissingManagedAccounts": false}`,
		"bool schema version":      `{"schemaVersion": true, "accounts": [], "deactivateMissingManagedAccounts": false}`,
		"missing accounts":         `{"schemaVersion": 1, "deactivateMissingManagedAccounts": false}`,
		"missing deactivate flag":  `{"schemaVersion": 1, "accounts": []}`,
		"accounts is an object":    `{"schemaVersion": 1, "accounts": {}, "deactivateMissingManagedAccounts": false}`,
		"string deactivate flag":   `{"schemaVersion": 1, "accounts": [], "deactivateMissingManagedAccounts": "no"}`,
		"trailing data":            planWith(accountJSON()) + ` {}`,
		"account is null":          planWith(`null`),
		"account is a string":      planWith(`"alice"`),
		"unknown account field":    planWith(accountJSON(`extra=1`)),
		"missing username":         planWith(accountJSON(`username=`)),
		"missing name":             planWith(accountJSON(`name=`)),
		"missing email":            planWith(accountJSON(`email=`)),
		"missing active":           planWith(accountJSON(`active=`)),
		"missing groups":           planWith(accountJSON(`groups=`)),
		"missing attributes":       planWith(accountJSON(`attributes=`)),
		"numeric username":         planWith(accountJSON(`username=1`)),
		"unsafe username":          planWith(accountJSON(`username="../x"`)),
		"bootstrap account":        planWith(accountJSON(`username="akadmin"`)),
		"automation account":       planWith(accountJSON(`username="nas-automation"`)),
		"outpost account":          planWith(accountJSON(`username="ak-outpost-1"`)),
		"empty name":               planWith(accountJSON(`name="  "`)),
		"null name":                planWith(accountJSON(`name=null`)),
		"empty email":              planWith(accountJSON(`email=""`)),
		"string active":            planWith(accountJSON(`active="yes"`)),
		"number active":            planWith(accountJSON(`active=1`)),
		"groups is a string":       planWith(accountJSON(`groups="nas_users"`)),
		"groups holds a number":    planWith(accountJSON(`groups=[1]`)),
		"application group":        planWith(accountJSON(`groups=["application.syncthing.access"]`)),
		"attributes is a list":     planWith(accountJSON(`attributes=[]`)),
		"numeric password":         planWith(accountJSON(`password=5`)),
		"empty password":           planWith(accountJSON(`password=""`)),
		"multiline password":       planWith(accountJSON(`password="a\nb"`)),
		"carriage return password": planWith(accountJSON(`password="a\rb"`)),
		"NUL password":             planWith(accountJSON(`password="a\u0000b"`)),
		"oversized password":       planWith(accountJSON(`password="` + strings.Repeat("p", 4097) + `"`)),
		"disabled administrator":   planWith(accountJSON(`active=false`, `groups=["nas_admin"]`)),
		"duplicate usernames":      planWith(accountJSON() + ", " + accountJSON()),
	}
	for name, plan := range cases {
		if _, err := ParseAccountPlan([]byte(plan)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err := ParseAccountPlan([]byte(planWith(accountJSON(`groups=["application.syncthing.access"]`))))
	wantError(t, err, "application capability assignments are Authentik-owned")
	_, err = ParseAccountPlan([]byte(planWith(accountJSON(`username="akadmin"`))))
	wantError(t, err, "bootstrap account")
	_, err = ParseAccountPlan([]byte(planWith(accountJSON() + ", " + accountJSON())))
	wantError(t, err, "Duplicate account-plan usernames: alice")
	_, err = ParseAccountPlan([]byte(planWith(accountJSON(`password="a\nb"`))))
	wantError(t, err, "exactly one non-empty line")
}

func TestParseAccountPlanRoleTransitions(t *testing.T) {
	role := func(fields ...string) []string {
		plan, err := ParseAccountPlan([]byte(planWith(accountJSON(fields...))))
		noError(t, err)
		return plan.Accounts[0].Roles.Strings()
	}
	cases := []struct {
		fields []string
		want   string
	}{
		{[]string{`groups=["nas_users"]`}, `nas_users`},
		{[]string{`groups=[]`}, `nas_users`},
		{[]string{`groups=["nas_guests"]`}, `nas_guests`},
		{[]string{`groups=["nas_admin"]`}, `nas_admin`},
		{[]string{`groups=["nas_admin", "nas_users"]`}, `nas_admin nas_users`},
		{[]string{`groups=["nas_users", "nas_disabled"]`}, `nas_users`},
		{[]string{`active=false`, `groups=["nas_users", "nas_disabled"]`}, `nas_disabled`},
		{[]string{`active=false`, `groups=[]`}, `nas_disabled`},
		{[]string{`groups=[" nas_users ", ""]`}, `nas_users`},
	}
	for _, tc := range cases {
		if got := strings.Join(role(tc.fields...), " "); got != tc.want {
			t.Errorf("%v: roles = %q, want %q", tc.fields, got, tc.want)
		}
	}
}

func TestAccountPlanFingerprintIgnoresPasswordsButNotContent(t *testing.T) {
	fingerprint := func(fields ...string) string {
		plan, err := ParseAccountPlan([]byte(planWith(accountJSON(fields...))))
		noError(t, err)
		return plan.Fingerprint()
	}
	one, two, none := fingerprint(`password="one"`), fingerprint(`password="two"`), fingerprint()
	if one != two || one == none || len(one) != 64 {
		t.Fatalf("fingerprints %s %s %s", one, two, none)
	}
	if fingerprint(`name="Other"`) == none || fingerprint(`attributes={"a": 1}`) == none {
		t.Fatal("fingerprint ignored plan content")
	}
	if fingerprint(`attributes={"a": 1, "b": 2}`) != fingerprint(`attributes={"b": 2, "a": 1}`) {
		t.Fatal("fingerprint depends on key order")
	}
}

func TestReadAccountPlanFromFileAndStdin(t *testing.T) {
	path := t.TempDir() + "/plan.json"
	writeFile(t, path, planWith(accountJSON()))
	if plan, err := ReadAccountPlan(path, nil); err != nil || len(plan.Accounts) != 1 {
		t.Fatalf("file: %v %v", plan, err)
	}
	if plan, err := ReadAccountPlan("-", strings.NewReader(planWith(accountJSON()))); err != nil || len(plan.Accounts) != 1 {
		t.Fatalf("stdin: %v %v", plan, err)
	}
	_, err := ReadAccountPlan("-", strings.NewReader(`{"accounts":[],"extra":1}`))
	wantError(t, err, "Invalid account plan")
	_, err = ReadAccountPlan(t.TempDir()+"/missing.json", nil)
	wantError(t, err, "Unable to read account plan")
	big := strings.NewReader(strings.Repeat(" ", maxAccountPlanBytes+1))
	_, err = ReadAccountPlan("-", big)
	wantError(t, err, "too large")
}
