package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func TestCaddyGroupsPatternMatchesWholeEntriesOnly(t *testing.T) {
	pattern := regexp.MustCompile(caddyGroupsPattern("application.vm-oci-probe.access", "nas_admin"))
	for groups, want := range map[string]bool{
		"nas_user":                                  false,
		"application.vm-oci-probe.access":           true,
		"nas_user|application.vm-oci-probe.access":  true,
		"application.vm-oci-probe.access|nas_user":  true,
		"application.vm-oci-probe.access-extra":     false,
		"applicationXvm-oci-probe.access":           false,
		"nas_user,application.vm-oci-probe.access":  false,
		"nas_user, application.vm-oci-probe.access": false,
		"x, nas_admin":                              false,
		"x|nas_admin":                               true,
		"nas_admin":                                 true,
		"nas_admins":                                false,
	} {
		if got := pattern.MatchString(groups); got != want {
			t.Errorf("%q: matched %v, want %v", groups, got, want)
		}
	}
}

func TestCaddyGroupsPatternAgreesWithTheVerifiedGrant(t *testing.T) {
	const capability, admin = "application.demo.access", "nas_admin"
	pattern := regexp.MustCompile(caddyGroupsPattern(capability, admin))
	tokens := []string{"x", capability, admin, "nas_admin_evil", capability + "-x", "|", ",", " ", "", "\n", "NAS_ADMIN"}
	groups := []string{""}
	for i := 0; i < len(groups) && len(groups) < 40000; i++ {
		for _, token := range tokens {
			groups = append(groups, groups[i]+token)
		}
	}
	for _, value := range append(groups, "x|nas_admin_evil", "nas_admin, x", "a||b", "|", "x|") {
		if got, want := pattern.MatchString(value), routerule.GroupsGrant(value, capability, admin); got != want {
			t.Fatalf("%q: regexp %v, verified grant %v", value, got, want)
		}
	}
}

func TestCaddyProjectRefusesAdminGroupsThatSpanEntries(t *testing.T) {
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	for _, admin := range []string{"", "a|b"} {
		args := []string{"caddy-project", "--identity-headers", filepath.Join(dir, "identity-headers.json"),
			"--probe-policy", filepath.Join(dir, "proxy-probes.caddy"), "--admin-group", admin}
		projectionOutput(t, 2, routeFixture, args...)
	}
	if !regexp.MustCompile(caddyGroupsPattern("application.demo.access", "")).MatchString("") {
		t.Fatal("an empty administrator group no longer matches users without groups; update this regression")
	}
}

func TestCaddyProjectRefusesRegistriesThatMissAWrittenHeader(t *testing.T) {
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	raw, err := os.ReadFile(filepath.Join(dir, "identity-headers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var registry []string
	if err := json.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}
	for _, name := range routerule.RequiredHeaders() {
		reduced, err := json.Marshal(slices.DeleteFunc(slices.Clone(registry), func(header string) bool { return header == name }))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "identity-headers.json")
		if err := os.WriteFile(path, reduced, 0o600); err != nil {
			t.Fatal(err)
		}
		projectionOutput(t, 1, routeFixture, "caddy-project", "--identity-headers", path,
			"--probe-policy", filepath.Join(dir, "proxy-probes.caddy"), "--admin-group", "nas_admin")
	}
}

func TestCaddyRoutesWriteOnlyRegisteredIdentityHeaders(t *testing.T) {
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	rendered := projectionOutput(t, 0, routeFixture, "caddy-project", "--identity-headers", filepath.Join(dir, "identity-headers.json"),
		"--probe-policy", filepath.Join(dir, "proxy-probes.caddy"), "--admin-group", "nas_admin")
	required := routerule.RequiredHeaders()
	written := regexp.MustCompile(`(?m)^ +request_header ((?:Remote|X-Authentik)-[A-Za-z]+) `).FindAllStringSubmatch(rendered, -1)
	if len(written) == 0 {
		t.Fatal("no identity header is written", rendered)
	}
	for _, match := range written {
		if !slices.ContainsFunc(required, func(name string) bool { return strings.EqualFold(name, match[1]) }) {
			t.Errorf("%s is written but not required in the registry", match[1])
		}
	}
	for _, line := range regexp.MustCompile(`copy_headers (.*)`).FindAllStringSubmatch(rendered, -1) {
		for _, name := range strings.Fields(line[1]) {
			if !slices.Contains(required, name) {
				t.Errorf("%s is copied but not required in the registry", name)
			}
		}
	}
}
