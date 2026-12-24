package editor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
)

const (
	editorAlpha = "# alpha notes\nschemaVersion: 3\nservices:\n  alpha: {name: Alpha, workload: {kind: daemon}, runtime: {type: systemd, unit: alpha.service}}\n"
	editorBeta  = "# beta notes\nschemaVersion: 3\nservices:\n  beta: {name: Beta, workload: {kind: daemon}, runtime: {type: systemd, unit: beta.service}}\n"
)

func splitEditorFixture(t *testing.T) compiler.Options {
	t.Helper()
	path := filepath.Join(t.TempDir(), "services")
	if _, err := desiredstate.Create(path, desiredstate.Files{"alpha.yaml": []byte(editorAlpha), "beta.yaml": []byte(editorBeta)}, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	return compiler.Options{Spec: path, Schema: v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json")}
}

func editorRevision(t *testing.T, options compiler.Options) string {
	t.Helper()
	snapshot, err := desiredstate.Read(options.Spec)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot.Revision()
}

func TestWritingDesiredStateRequiresTheRevisionOfAnExistingFile(t *testing.T) {
	options := compiler.Options{Spec: filepath.Join(t.TempDir(), "services.yaml"), Schema: v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json")}
	first, second := "schemaVersion: 3\nservices: {}\n", "schemaVersion: 3\nservices: {}\ngeneration: 2\n"
	replace := func(raw, revision string) (map[string]any, error) {
		return Replace(strings.NewReader(raw), options, Input{Revision: revision})
	}

	if _, err := replace(first, ""); err != nil {
		t.Fatalf("an absent authority is created without a revision: %v", err)
	}
	if _, err := replace(second, ""); err == nil || !strings.Contains(err.Error(), "revision is required") {
		t.Fatalf("an existing authority was replaced without a revision: %v", err)
	}
	if _, err := replace(second, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "revision conflict") {
		t.Fatalf("%v", err)
	}
	if got, _ := os.ReadFile(options.Spec); string(got) != first {
		t.Fatalf("authority changed: %q", got)
	}
	result, err := replace(second, editorRevision(t, options))
	if err != nil || result["revision"] != editorRevision(t, options) {
		t.Fatalf("%v %v", result, err)
	}
	if got, _ := os.ReadFile(options.Spec); string(got) != second {
		t.Fatalf("authority not replaced: %q", got)
	}
}

func TestApplicationEditChangesOnlyItsFile(t *testing.T) {
	options := splitEditorFixture(t)
	edited := strings.Replace(editorAlpha, "name: Alpha", "name: Renamed", 1)
	stale := editorRevision(t, options)
	if _, err := Replace(strings.NewReader(edited), options, Input{Revision: stale, Application: "alpha"}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := desiredstate.Read(options.Spec)
	if err != nil || string(snapshot.Files["alpha.yaml"]) != edited || string(snapshot.Files["beta.yaml"]) != editorBeta {
		t.Fatalf("%v %q", err, snapshot.Files)
	}
	// The revision covers all files, so an edit of another application conflicts.
	if _, err := Replace(strings.NewReader(editorBeta), options, Input{Revision: stale, Application: "beta"}); err == nil || !strings.Contains(err.Error(), "revision conflict") {
		t.Fatalf("stale edit accepted: %v", err)
	}
}

func TestApplicationEditIsValidatedAgainstTheWholeAuthority(t *testing.T) {
	options := splitEditorFixture(t)
	before := editorRevision(t, options)
	missing := strings.Replace(editorAlpha, "runtime:", "storage: [{resource: absent, mountPath: /data}], runtime:", 1)
	for name, test := range map[string]struct{ application, raw, want string }{
		"service of another file": {"gamma", editorBeta, "defined in both"},
		"dangling reference":      {"alpha", missing, "unknown storage resource"},
		"traversal":               {"../alpha", editorAlpha, "invalid application file"},
		"whole document as YAML":  {"", editorAlpha, "name the application"},
	} {
		_, err := Replace(strings.NewReader(test.raw), options, Input{Revision: before, Application: test.application})
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if editorRevision(t, options) != before {
		t.Fatal("a rejected edit changed the authority")
	}
}

func TestModeEditSpansApplicationFiles(t *testing.T) {
	options := splitEditorFixture(t)
	if _, err := EditModes(map[string]string{"alpha": "off", "beta": "off"}, options); err != nil {
		t.Fatal(err)
	}
	snapshot, err := desiredstate.Read(options.Spec)
	if err != nil {
		t.Fatal(err)
	}
	for name, note := range map[string]string{"alpha.yaml": "# alpha notes", "beta.yaml": "# beta notes"} {
		if raw := string(snapshot.Files[name]); !strings.Contains(raw, "enabled: false") || !strings.Contains(raw, note) {
			t.Errorf("%s: %s", name, raw)
		}
	}
	before := snapshot.Revision()
	if _, err := EditModes(map[string]string{"alpha": "always", "ghost": "off"}, options); err == nil || editorRevision(t, options) != before {
		t.Fatalf("a partly unknown edit was applied: %v", err)
	}
}

func TestWholeJSONReplacementKeepsUnchangedApplicationFiles(t *testing.T) {
	options := splitEditorFixture(t)
	inspected, err := Inspect(options.Spec, options.Schema)
	if err != nil {
		t.Fatal(err)
	}
	document := statusMap(inspected["document"])
	services := statusMap(document["services"])
	statusMap(services["alpha"])["name"] = "Renamed"
	services["gamma"] = map[string]any{"name": "Gamma", "workload": map[string]any{"kind": "daemon"}, "runtime": map[string]any{"type": "systemd", "unit": "gamma.service"}}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	revision, _ := inspected["revision"].(string)
	if _, err := Replace(strings.NewReader(string(raw)), options, Input{Revision: revision, JSON: true}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := desiredstate.Read(options.Spec)
	if err != nil || len(snapshot.Files) != 3 || string(snapshot.Files["beta.yaml"]) != editorBeta ||
		!strings.Contains(string(snapshot.Files["alpha.yaml"]), "Renamed") || !strings.Contains(string(snapshot.Files["gamma.yaml"]), "Gamma") {
		t.Fatalf("%v %q", err, snapshot.Files)
	}
}

func TestRemovingAnApplicationNeedsItsFileAndRevision(t *testing.T) {
	options := splitEditorFixture(t)
	if _, err := RemoveApplication(options, editorRevision(t, options), "gamma"); err == nil {
		t.Fatal("an absent application was removed")
	}
	if _, err := RemoveApplication(options, editorRevision(t, options), "alpha"); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(options.Spec); err != nil || len(entries) != 1 || entries[0].Name() != "beta.yaml" {
		t.Fatalf("%v %v", entries, err)
	}
	if _, err := RemoveApplication(options, editorRevision(t, options), "beta"); err == nil {
		t.Fatal("the last file was removed")
	}
}

func TestStatusKeepsTheRowsOfReadableApplications(t *testing.T) {
	options := splitEditorFixture(t)
	if err := os.WriteFile(filepath.Join(options.Spec, "beta.yaml"), []byte("services: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Status(options.Spec, options.Schema, "")
	if err != nil {
		t.Fatal(err)
	}
	rows := result["services"].([]Object)
	if len(rows) != 1 || rows[0]["id"] != "alpha" || !strings.Contains(result["error"].(string), "beta") {
		t.Fatalf("%v", result)
	}
}

func v2TestFixturePath(t *testing.T, variable, relative string) string {
	t.Helper()
	if path := os.Getenv(variable); path != "" {
		return path
	}
	path, err := filepath.Abs(filepath.Join("../../..", relative))
	if err != nil {
		t.Fatal(err)
	}
	return path
}
