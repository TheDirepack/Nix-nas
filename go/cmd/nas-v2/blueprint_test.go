package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func blueprintEffectiveSource() string {
	return `{
  "schemaVersion": 3,
  "services": {"demo": {"enabled": true, "name": "Demo"}},
  "derived": {
    "authorization": {
      "demo": {
        "capabilities": {
          "access": "application.demo.access",
          "admin": "application.demo.admin"
        }
      }
    },
    "routes": [
      {
        "service": "demo",
        "route": "web",
        "authMode": "identity",
        "requiredCapability": "application.demo.access",
        "exposure": {"type": "path", "paths": ["/demo/"]},
        "portal": {"visible": true, "title": "Demo UI"}
      }
    ]
  }
}`
}

func emptyBlueprintEffectiveSource() string {
	return `{"schemaVersion": 3, "services": {}, "derived": {"authorization": {}, "routes": []}}`
}

func blueprintFixture(t *testing.T) (effectivePath, blueprintPath, manifestPath, stagedPath string) {
	t.Helper()
	root := t.TempDir()
	return filepath.Join(root, "effective.json"), filepath.Join(root, "blueprint.yaml"),
		filepath.Join(root, "objects.json"), filepath.Join(root, "objects.next.json")
}

func writeBlueprintSource(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readBlueprintFile(t *testing.T, path string) (string, bool) {
	t.Helper()
	body, err := os.ReadFile(path) // #nosec G304 -- the fixture path is this test's own temp directory
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(body), true
}

func stageBlueprint(t *testing.T, effectivePath, blueprintPath, manifestPath, stagedPath string) {
	t.Helper()
	if err := generateBlueprint(effectivePath, blueprintPath, manifestPath, stagedPath, "nas.example.test"); err != nil {
		t.Fatal(err)
	}
}

func TestBlueprintRejectsControlCharactersBeforePublishing(t *testing.T) {
	t.Setenv("NAS_IDENTITY_ADMIN_GROUP", "nas_admin")
	for _, escaped := range []string{`\u007f`, `\u0080`, `\u009f`, `\u2028`, `\u2029`} {
		t.Run(escaped, func(t *testing.T) {
			effective, blueprint, manifest, staged := blueprintFixture(t)
			writeBlueprintSource(t, effective, strings.Replace(blueprintEffectiveSource(), "Demo UI", "Demo"+escaped+"UI", 1))
			writeBlueprintSource(t, blueprint, "existing blueprint")
			err := generateBlueprint(effective, blueprint, manifest, staged, "nas.example.test")
			if err == nil || !strings.Contains(err.Error(), "control character") {
				t.Fatalf("expected control-character refusal, got %v", err)
			}
			if got, _ := readBlueprintFile(t, blueprint); got != "existing blueprint" {
				t.Fatal("invalid title replaced the previous blueprint")
			}
			if _, exists := readBlueprintFile(t, staged); exists {
				t.Fatal("invalid title published a staged manifest")
			}
		})
	}
}

func TestBlueprintMarksOnlyCockpitAdminAsRootEquivalent(t *testing.T) {
	var effective blueprintEffective
	if err := json.Unmarshal([]byte(strings.ReplaceAll(blueprintEffectiveSource(), "demo", "cockpit")), &effective); err != nil {
		t.Fatal(err)
	}
	raw, _, err := renderBlueprint(effective, "nas.example.test", "nas_admin", blueprintManifest{})
	if err != nil {
		t.Fatal(err)
	}
	const marker = "nasPrivilege: host-root-equivalent"
	if strings.Count(string(raw), marker) != 1 {
		t.Fatalf("expected exactly one root-equivalent group:\n%s", raw)
	}
	for _, entry := range strings.Split(string(raw), "  - model: ") {
		if strings.Contains(entry, marker) && !strings.Contains(entry, `name: "application.cockpit.admin"`) {
			t.Fatalf("root-equivalent grant attached to the wrong group: %s", entry)
		}
	}
}

func TestBlueprintGenerationRetainsInterruptedApplyObjects(t *testing.T) {
	t.Setenv("NAS_IDENTITY_ADMIN_GROUP", "nas_admin")
	effectivePath, blueprintPath, manifestPath, stagedPath := blueprintFixture(t)
	writeBlueprintSource(t, effectivePath, blueprintEffectiveSource())
	stageBlueprint(t, effectivePath, blueprintPath, manifestPath, stagedPath)

	writeBlueprintSource(t, effectivePath, emptyBlueprintEffectiveSource())
	for range 2 {
		stageBlueprint(t, effectivePath, blueprintPath, manifestPath, stagedPath)
		blueprint, ok := readBlueprintFile(t, blueprintPath)
		if !ok {
			t.Fatal("the staged blueprint is missing")
		}
		for _, expected := range []string{
			`slug: "v2-demo-web"`, `name: "application.demo.access"`, `name: "application.demo.admin"`, "state: absent",
		} {
			if !strings.Contains(blueprint, expected) {
				t.Errorf("interrupted apply lost %q:\n%s", expected, blueprint)
			}
		}
		if _, ok := readBlueprintFile(t, manifestPath); ok {
			t.Fatal("the applied manifest advanced before the commit")
		}
	}

	if err := commitBlueprint(stagedPath, manifestPath); err != nil {
		t.Fatal(err)
	}
	committed, ok := readBlueprintFile(t, manifestPath)
	if !ok {
		t.Fatal("the committed manifest is missing")
	}
	var applied map[string]any
	if err := json.Unmarshal([]byte(committed), &applied); err != nil {
		t.Fatal(err)
	}
	_, stale := applied["recovery"]
	if stale || len(applied) != 3 || applied["schemaVersion"] != float64(1) ||
		!reflect.DeepEqual(applied["groups"], []any{}) || !reflect.DeepEqual(applied["applications"], []any{}) {
		t.Errorf("committed manifest = %q", committed)
	}
	if _, ok := readBlueprintFile(t, stagedPath); ok {
		t.Fatal("the staged manifest survived the commit")
	}
	stageBlueprint(t, effectivePath, blueprintPath, manifestPath, stagedPath)
	blueprint, _ := readBlueprintFile(t, blueprintPath)
	if !strings.Contains(blueprint, "entries: []") {
		t.Errorf("recovered state did not render an empty blueprint:\n%s", blueprint)
	}
}

func TestStagedManifestRecordsTheObjectUnionForRecovery(t *testing.T) {
	t.Setenv("NAS_IDENTITY_ADMIN_GROUP", "nas_admin")
	effectivePath, blueprintPath, manifestPath, stagedPath := blueprintFixture(t)
	writeBlueprintSource(t, effectivePath, blueprintEffectiveSource())
	stageBlueprint(t, effectivePath, blueprintPath, manifestPath, stagedPath)

	var staged blueprintManifest
	body, ok := readBlueprintFile(t, stagedPath)
	if !ok {
		t.Fatal("the staged manifest is missing")
	}
	if err := json.Unmarshal([]byte(body), &staged); err != nil {
		t.Fatal(err)
	}
	if staged.Recovery == nil {
		t.Fatal("the staged manifest records no recovery block")
	}
	union := map[string]bool{"application.demo.access": true, "application.demo.admin": true}
	if len(staged.Recovery.Groups) != len(union) {
		t.Fatalf("recovery groups = %v", staged.Recovery.Groups)
	}
	for _, group := range staged.Recovery.Groups {
		if !union[group] {
			t.Errorf("recovery groups = %v", staged.Recovery.Groups)
		}
	}
	if len(staged.Recovery.Applications) != 1 || staged.Recovery.Applications[0] != "v2-demo-web" {
		t.Errorf("recovery applications = %v", staged.Recovery.Applications)
	}

	stale := `{"schemaVersion":1,"groups":[],"applications":["v2-demo-web"],"recovery":{"schemaVersion":1,"groups":["application.gone.access"],"applications":["v2-stale-web"]}}`
	writeBlueprintSource(t, stagedPath, stale)
	stageBlueprint(t, effectivePath, blueprintPath, manifestPath, stagedPath)
	blueprint, _ := readBlueprintFile(t, blueprintPath)
	for _, expected := range []string{`slug: "v2-stale-web"`, `name: "application.gone.access"`, "state: absent"} {
		if !strings.Contains(blueprint, expected) {
			t.Errorf("the recovery union was not staged for removal: %q", expected)
		}
	}
	if _, ok := readBlueprintFile(t, manifestPath); ok {
		t.Fatal("the applied manifest advanced before the commit")
	}
}

func TestStagedManifestRejectsUnsafeRecoveryBlocks(t *testing.T) {
	effectivePath, blueprintPath, manifestPath, stagedPath := blueprintFixture(t)
	writeBlueprintSource(t, effectivePath, blueprintEffectiveSource())
	for name, staged := range map[string]string{
		"missing groups":    `{"schemaVersion":1,"groups":[],"applications":[],"recovery":{"schemaVersion":1,"applications":[]}}`,
		"null applications": `{"schemaVersion":1,"groups":[],"applications":[],"recovery":{"schemaVersion":1,"groups":[],"applications":null}}`,
		"unsafe identifier": `{"schemaVersion":1,"groups":[],"applications":[],"recovery":{"schemaVersion":1,"groups":["nas_admin"],"applications":[]}}`,
		"unsafe version":    `{"schemaVersion":1,"groups":[],"applications":[],"recovery":{"schemaVersion":2,"groups":[],"applications":[]}}`,
		"nested manifests":  `{"schemaVersion":1,"groups":[],"applications":[],"recovery":{"schemaVersion":1,"groups":[],"applications":[],"recovery":{"schemaVersion":1,"groups":[],"applications":[]}}}`,
		"duplicate entry":   `{"schemaVersion":1,"groups":[],"applications":["v2-demo-web","v2-demo-web"],"recovery":{"schemaVersion":1,"groups":[],"applications":[]}}`,
		"unsafe top list":   `{"schemaVersion":1,"groups":["nas_admin"],"applications":[],"recovery":{"schemaVersion":1,"groups":[],"applications":[]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			writeBlueprintSource(t, stagedPath, staged)
			prior, _ := readBlueprintFile(t, stagedPath)
			if err := generateBlueprint(effectivePath, blueprintPath, manifestPath, stagedPath, "nas.example.test"); err == nil {
				t.Fatal("an unsafe staged manifest was accepted")
			}
			if body, _ := readBlueprintFile(t, stagedPath); body != prior {
				t.Errorf("a rejected staged manifest was rewritten: %q", body)
			}
		})
	}
}

func TestCommitBlueprintRejectsAnUnsafeStagedManifest(t *testing.T) {
	effectivePath, _, manifestPath, stagedPath := blueprintFixture(t)
	writeBlueprintSource(t, effectivePath, blueprintEffectiveSource())
	writeBlueprintSource(t, stagedPath, `{"schemaVersion":1,"groups":["nas_admin"],"applications":[]}`)
	if err := commitBlueprint(stagedPath, manifestPath); err == nil {
		t.Fatal("an unsafe staged manifest was committed")
	}
	if _, ok := readBlueprintFile(t, manifestPath); ok {
		t.Fatal("an unsafe staged manifest advanced the applied manifest")
	}
}

func TestBlueprintRenderPassesTheAdminBindingToAuthentik(t *testing.T) {
	effectivePath, blueprintPath, manifestPath, stagedPath := blueprintFixture(t)
	writeBlueprintSource(t, effectivePath, blueprintEffectiveSource())
	if err := generateBlueprint(effectivePath, blueprintPath, manifestPath, stagedPath, "nas.example.test"); err != nil {
		t.Fatal(err)
	}
	blueprint, ok := readBlueprintFile(t, blueprintPath)
	if !ok {
		t.Fatal("the staged blueprint is missing")
	}
	if !strings.Contains(blueprint, "group: !Find [authentik_core.group, [name, \"nas_admin\"]]") {
		t.Errorf("the blueprint does not bind the admin group:\n%s", blueprint)
	}
}

func TestBlueprintObjectNamespaces(t *testing.T) {
	groups, apps := []string{"application.media.read"}, []string{"v2-media"}
	if err := validateBlueprintObjects(groups, apps); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ groups, apps []string }{
		{apps, nil}, {nil, groups}, {append(groups, groups[0]), apps}, {groups, append(apps, apps[0])},
	} {
		if validateBlueprintObjects(test.groups, test.apps) == nil {
			t.Errorf("accepted groups %v, apps %v", test.groups, test.apps)
		}
	}
}
