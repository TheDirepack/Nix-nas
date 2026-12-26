package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/apply"
	"github.com/TheDirepack/Nix-nas/go/internal/authentik"
	"github.com/TheDirepack/Nix-nas/go/internal/projection"
)

// mutateDocument sets the value at a slash-separated path; a nil value deletes it.
func mutateDocument(t *testing.T, document map[string]any, path string, value any) {
	t.Helper()
	keys := strings.Split(path, "/")
	for _, key := range keys[:len(keys)-1] {
		next, ok := document[key].(map[string]any)
		if !ok {
			t.Fatalf("%s: %q is not an object", path, key)
		}
		document = next
	}
	last := keys[len(keys)-1]
	if value == nil {
		delete(document, last)
		return
	}
	document[last] = value
}

type list = []any

type fields = map[string]any

// A projection reads a compiled document that another process wrote, so each
// one refuses a document the compiler would not have produced.
func TestProjectionsRefuseAlteredEffectiveState(t *testing.T) {
	options, effective := referenceAppliance(t)
	accept := v2TestExecutable(t, "true")
	options.Validators = projection.ValidationTools{Analyzer: accept, Quadlet: accept, Libvirt: accept}
	options.Caddy.Executable = accept
	pristine, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	outside, apps := t.TempDir(), options.Systemd.AppRoot
	for _, name := range []string{"database/database.container", "media/compose.yaml", "sensor/domain.xml"} {
		data, err := os.ReadFile(filepath.Join(apps, name))
		if err != nil {
			t.Fatal(err)
		}
		directory, file := filepath.Split(name)
		if err := os.WriteFile(filepath.Join(outside, file), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, file), filepath.Join(apps, directory, "escape-"+file)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		path, want string
		value      any
	}{
		// Backups: exactly one path, one dataset and one dump job per resource.
		{path: "storageResources/exports/stateClass", value: "derived", want: "must be authoritative"},
		{path: "storageResources/dump/scope", value: "user", want: "must use system scope"},
		{path: "storageResources/dump/backup", value: fields{"enabled": true}, want: "must not be independently backup-enabled"},
		{path: "storageResources/dump/path", value: "/srv/exports", want: "must differ from its authoritative source"},
		{path: "storageResources/dump/path", value: "/srv/photos", want: "same restic source"},
		{path: "storageResources/dump/stateClass", value: "cache", want: "found 0"},
		{path: "services/nightly/enabled", value: false, want: "found 0"},
		{path: "services/nightly/managed", value: false, want: "found 0"},
		{path: "services/nightly/workload/kind", value: "daemon", want: "not a job"},
		{path: "derived/runtime/nightly/ownerUnit", value: "", want: "invalid owner unit"},
		{path: "storageResources/photos/path", value: "/srv/exports", want: "same path"},
		{path: "storageResources/photos/path", value: "/srv/dump", want: "same restic source"},
		{path: "storageResources/photos/path", value: "/srv/../etc", want: "absolute safe path"},
		{path: "storageResources/photos/backup", want: "is invalid"},
		{path: "storageResources/photos/backup/consistency", value: "guess", want: "unsupported consistency"},
		{path: "storageResources/photos", want: "is missing"},
		{path: "derived/backupResources", want: "missing backup resource metadata"},
		{path: "derived/backupResources", value: list{"absent"}, want: "is missing"},
		{path: "derived/backupResources", value: list{"../photos"}, want: "identity is invalid"},

		// Sources stay regular files inside the application's own directory.
		{path: "services/database/runtime/source", value: outside + "/database.container", want: "beneath its managed app root"},
		{path: "services/media/runtime/source", value: outside + "/compose.yaml", want: "beneath its managed app root"},
		{path: "services/sensor/runtime/source", value: outside + "/domain.xml", want: "beneath its managed app root"},
		{path: "services/database/runtime/source", value: apps + "/database/escape-database.container", want: "escapes its managed app root"},
		{path: "services/media/runtime/source", value: apps + "/media/escape-compose.yaml", want: "beneath its managed app root"},
		{path: "services/sensor/runtime/source", value: apps + "/sensor/escape-domain.xml", want: "beneath its managed app root"},
		{path: "services/sensor/runtime/source", value: apps + "/sensor", want: "safe XML path"},

		// Sessions run as a user from a direct image with no fixed ingress.
		{path: "services/desk/runtime/type", value: "quadlet", want: "requires direct OCI runtime"},
		{path: "services/desk/runtime/image", value: "--privileged", want: "image is invalid"},
		{path: "services/desk/runtime/pull", value: "sometimes", want: "pull policy is invalid"},
		{path: "services/desk/routes", value: fields{"main": fields{}}, want: "fixed routes"},
		{path: "services/desk/readiness", value: fields{"probes": list{}}, want: "readiness probe"},
		{path: "services/desk/workload/schedules", value: list{fields{"calendar": "daily"}}, want: "schedules"},
		{path: "credentials/api-key", want: "is missing"},
		{path: "credentials/api-key/required", value: false, want: "optional"},
		{path: "storageResources/catalogue/path", value: "", want: "is missing"},

		// Activation proxies only to a loopback-reachable upstream.
		{path: "services/office/routes/main/target/host", value: "a b", want: "must use a loopback host"},
		{path: "services/office/routes/main/target/host", value: "{env.HOME}", want: "must use a loopback host"},
		{path: "services/office/routes/main/target/host", value: "[::1]", want: "must use a loopback host"},
		{path: "services/office/routes/main/target/port", value: 0, want: "missing its TCP target port"},

		// Routes and the portal.
		{path: "derived/routes", want: "compiled route office.main is missing"},
		{path: "services", want: "is missing services"},
		{path: "schemaVersion", value: 2, want: "schema version 3"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var altered map[string]any
			if err := json.Unmarshal(pristine, &altered); err != nil {
				t.Fatal(err)
			}
			mutateDocument(t, altered, tc.path, tc.value)
			_, err := apply.Files(t.Context(), options, altered)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v: error = %v, want %q", tc.value, err, tc.want)
			}
		})
	}
}

func TestBlueprintRefusesAlteredAuthorization(t *testing.T) {
	_, effective := referenceAppliance(t)
	pristine, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	route := func(change func(fields)) any {
		value := fields{
			"service": "photos", "route": "main", "authMode": "identity", "requiredCapability": "application.photos.access",
			"exposure": fields{"type": "path", "paths": list{"/photos"}}, "portal": fields{"visible": true},
		}
		change(value)
		return list{value}
	}
	for _, tc := range []struct {
		path, want string
		value      any
	}{
		{path: "derived/authorization/photos/capabilities", want: "missing capabilities"},
		{path: "derived/authorization/photos/capabilities", value: fields{"access": "nas_admin"}, want: "unsafe for its service"},
		{path: "derived/authorization/photos/capabilities", value: fields{"access": "application.office.access"}, want: "unsafe for its service"},
		{path: "derived/routes", value: list{nil}, want: "must contain objects"},
		{path: "derived/routes", value: route(func(r fields) { r["requiredCapability"] = "application.office.access" }), want: "invalid service capability"},
		{path: "derived/routes", value: route(func(r fields) { r["requiredCapability"] = "" }), want: "invalid service capability"},
		{path: "derived/routes", value: route(func(r fields) { r["route"] = "" }), want: "invalid service capability"},
		{path: "derived/routes", value: route(func(r fields) { r["route"] = "MAIN/../x" }), want: "slug is unsafe"},
		{path: "derived/routes", value: append(route(func(fields) {}).(list), route(func(fields) {}).(list)...), want: "duplicate Authentik application"},
		{path: "derived/routes", value: route(func(r fields) { r["exposure"] = fields{"type": "path", "paths": list{"//evil.test"}} }), want: "no safe launch URL"},
		{path: "derived/routes", value: route(func(r fields) { r["exposure"] = fields{"type": "path"} }), want: "no safe launch URL"},
		{path: "derived/routes", value: route(func(r fields) { r["exposure"] = fields{"type": "hostname", "hostnames": list{"a@evil.test"}} }), want: "no safe launch URL"},
		{path: "schemaVersion", value: 2, want: "missing V3 authorization"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			var altered map[string]any
			if err := json.Unmarshal(pristine, &altered); err != nil {
				t.Fatal(err)
			}
			mutateDocument(t, altered, tc.path, tc.value)
			raw, err := json.Marshal(altered)
			if err != nil {
				t.Fatal(err)
			}
			var state authentik.State
			if err := json.Unmarshal(raw, &state); err != nil {
				t.Fatal(err)
			}
			if _, _, err := authentik.Render(state, "nas.test", authentik.Manifest{}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v: error = %v, want %q", tc.value, err, tc.want)
			}
		})
	}
}

func TestCheckSourcesReportsEveryRefusedService(t *testing.T) {
	options, effective := referenceAppliance(t)
	root := options.Systemd.AppRoot
	if err := projection.CheckSources(effective, root); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"database/database.container": "[Container]\nImage=app:1\nPodmanArgs=--privileged\n",
		"media/compose.yaml":          "services: {server: {image: app, privileged: true}}\n",
		"sensor/domain.xml":           `<domain type="kvm"><name>other</name></domain>`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err := projection.CheckSources(effective, root)
	for _, want := range []string{`"database"`, "PodmanArgs", `"media"`, `sets "privileged"`, `"sensor"`, "another owner"} {
		requireRefusal(t, err, want)
	}
}

func requireRefusal(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Fatalf("got %v, want %q", err, want)
	}
}
