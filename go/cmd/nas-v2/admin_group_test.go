package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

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
