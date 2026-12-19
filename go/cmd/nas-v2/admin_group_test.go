package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func managedCaddyOptions(t *testing.T) caddyApplyOptions {
	t.Helper()
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	return caddyApplyOptions{
		output: "/run/nas-control/caddy-managed.conf", executable: "caddy",
		lanHost: "nas.local", upstream: "127.0.0.1:1022", authentikPath: "/identity/",
		adminGroup:       "nas_admin",
		identityRegistry: filepath.Join(dir, "identity-headers.json"),
		probePolicy:      filepath.Join(dir, "proxy-probes.caddy"),
	}
}

func TestAdministratorGroupOverrideReachesCaddyPortalAndBlueprint(t *testing.T) {
	t.Setenv("NAS_IDENTITY_ADMIN_GROUP", "custom_admin")
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")

	caddy := projectionOutput(t, 0, routeFixture, "caddy-project",
		"--identity-headers", filepath.Join(dir, "identity-headers.json"),
		"--probe-policy", filepath.Join(dir, "proxy-probes.caddy"))
	if !strings.Contains(caddy, "custom_admin") || strings.Contains(caddy, "nas_admin") {
		t.Errorf("caddy ignored the administrator group override:\n%s", caddy)
	}

	var portal portalProjection
	raw := projectionOutput(t, 0, routeFixture, "portal-project")
	if err := json.Unmarshal([]byte(raw), &portal); err != nil || len(portal.Entries) == 0 {
		t.Fatal(raw, err)
	}
	for _, entry := range portal.Entries {
		if !slices.Contains(entry.Access.Groups, "custom_admin") || slices.Contains(entry.Access.Groups, "nas_admin") {
			t.Errorf("portal entry %q groups %v", entry.URL, entry.Access.Groups)
		}
	}

	effectivePath, blueprintPath, manifestPath, stagedPath := blueprintFixture(t)
	writeBlueprintSource(t, effectivePath, blueprintEffectiveSource())
	stageBlueprint(t, effectivePath, blueprintPath, manifestPath, stagedPath)
	blueprint, ok := readBlueprintFile(t, blueprintPath)
	if !ok || !strings.Contains(blueprint, `[name, "custom_admin"]`) || strings.Contains(blueprint, `"nas_admin"`) {
		t.Errorf("blueprint ignored the administrator group override:\n%s", blueprint)
	}
}

func TestManagedCaddyProjectionRefusesAdminGroupsThatSpanEntries(t *testing.T) {
	options := managedCaddyOptions(t)
	for _, admin := range []string{"", "a|b"} {
		broken := options
		broken.adminGroup = admin
		if _, _, err := readCaddyProjectionPolicy(broken); err == nil {
			t.Errorf("managed apply admitted administrator group %q", admin)
		}
	}
	if _, _, err := readCaddyProjectionPolicy(options); err != nil {
		t.Fatalf("managed apply refused a valid administrator group: %v", err)
	}
}

func TestManagedCaddyProjectionRefusesAnIncompleteIdentityRegistry(t *testing.T) {
	options := managedCaddyOptions(t)
	required := routerule.RequiredHeaders()
	raw, err := json.Marshal(required[:len(required)-1])
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "identity-headers.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	broken := options
	broken.identityRegistry = path
	if _, _, err := readCaddyProjectionPolicy(broken); err == nil {
		t.Error("managed apply admitted a registry that omits a required identity header")
	}
	if _, _, err := readCaddyProjectionPolicy(options); err != nil {
		t.Fatalf("managed apply refused the packaged registry: %v", err)
	}
}

func TestPortalProjectionRefusesAdminGroupsThatSpanEntries(t *testing.T) {
	var state portalEffective
	if err := json.Unmarshal([]byte(routeFixture), &state); err != nil {
		t.Fatal(err)
	}
	for _, admin := range []string{"", "a|b"} {
		if _, err := projectPortal(state, admin); err == nil {
			t.Errorf("portal projection admitted administrator group %q", admin)
		}
	}
	if _, err := projectPortal(state, "nas_admin"); err != nil {
		t.Fatalf("portal projection refused a valid administrator group: %v", err)
	}
}

func TestBlueprintProjectionRefusesAdminGroupsThatSpanEntries(t *testing.T) {
	var effective blueprintEffective
	if err := json.Unmarshal([]byte(blueprintEffectiveSource()), &effective); err != nil {
		t.Fatal(err)
	}
	for _, admin := range []string{"", "a|b"} {
		if _, _, err := renderBlueprint(effective, "nas.local", admin, blueprintManifest{}); err == nil {
			t.Errorf("blueprint projection admitted administrator group %q", admin)
		}
	}
	if _, _, err := renderBlueprint(effective, "nas.local", "nas_admin", blueprintManifest{}); err != nil {
		t.Fatalf("blueprint projection refused a valid administrator group: %v", err)
	}
}
