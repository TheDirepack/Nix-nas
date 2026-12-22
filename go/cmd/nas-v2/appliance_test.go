package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2store"
)

const applianceFixture = "testdata/appliance"

const installedApps = "/var/lib/nas-control/apps"

// referenceAppliance compiles testdata/appliance and returns the options that
// project it. Real systemd, Quadlet and Caddy validators are used when installed.
func referenceAppliance(t *testing.T) (managedApply, map[string]any) {
	t.Helper()
	root, desired, schema, _ := applyCLIFixture(t)
	if err := os.CopyFS(root, os.DirFS(applianceFixture)); err != nil {
		t.Fatal(err)
	}
	apps := filepath.Join(root, "apps")
	platform := filepath.Join(root, "platform.json")
	if err := os.WriteFile(platform, []byte(`{"schemaVersion":1,"capabilities":{"kvm":true},
		"accelerators":{"AMD":{"selectors":[{"type":"device","value":"/dev/dri/renderD128"}]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_V2_PLATFORM", platform)
	t.Setenv("NAS_V2_SCHEMA", schema)
	t.Setenv("NAS_V2_FIREWALLD_ENABLED", "1")
	t.Setenv("NAS_V2_VLAN_PARENT", "eno2")
	t.Setenv("NAS_V2_VIRT_XML_VALIDATE_BIN", v2TestExecutable(t, "true"))

	options := defaultManagedApply()
	accept := v2TestExecutable(t, "true")
	options.validators.quadlet = cmp.Or(os.Getenv("NAS_V2_QUADLET_GENERATOR_BIN"), "/usr/lib/systemd/system-generators/podman-system-generator")
	if _, err := os.Stat(options.validators.quadlet); err != nil {
		options.validators.quadlet = accept
	} else if analyzer, err := exec.LookPath("systemd-analyze"); err == nil {
		options.validators.analyzer = analyzer
		units := t.TempDir()
		for _, name := range []string{"console.service", "foreign.service", "libvirtd.service", "nas-protected-services.target", "nas-managed-services-reconcile.service"} {
			body := "[Service]\nExecStart=" + accept + "\n"
			if strings.HasSuffix(name, ".target") {
				body = "[Unit]\n"
			}
			if err := os.WriteFile(filepath.Join(units, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("SYSTEMD_UNIT_PATH", units+":")
	}
	if caddy, err := exec.LookPath("caddy"); err == nil {
		options.caddy.executable = caddy
	}
	options.systemd.runner = accept
	options.systemd.systemctl = "/bin/systemctl"
	// These stand-ins carry the generated Compose override into the unit, so the
	// golden file shows what V2 adds to the application's own model.
	options.systemd.compose = composeNativeTools{
		podman:   writeProjectionTestTool(t, `cat "$7"`),
		provider: "/bin/podman-compose",
		podlet:   writeProjectionTestTool(t, `{ printf '[Container]\nImage=example.invalid/media:1\n'; sed 's/^/# /' "$4"; } > "$2/server.container"`),
	}
	options.systemd.virsh = "/bin/virsh"
	snapshot, err := v2store.Read(desired)
	if err != nil {
		t.Fatal(err)
	}
	effective, _, err := compileApplySnapshot(snapshot, options.offlineOptions)
	if err != nil {
		t.Fatal(err)
	}
	// The compiler admits only sources below the installed application root.
	raw, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	effective = nil
	if err := json.Unmarshal(bytes.ReplaceAll(raw, []byte(installedApps), []byte(apps)), &effective); err != nil {
		t.Fatal(err)
	}
	return options, effective
}

// TestReferenceApplianceProjection pins the native configuration an apply publishes for an
// appliance that uses each runtime. Set NAS_V2_UPDATE_GOLDEN=1 to rewrite the
// golden file, then review its difference as generated configuration. The real
// systemd, Quadlet and Caddy validators check it wherever they are installed.
func TestReferenceApplianceProjection(t *testing.T) {
	options, effective := referenceAppliance(t)
	files, err := collectApplyFiles(t.Context(), options, effective)
	if err != nil {
		t.Fatal(err)
	}
	var published strings.Builder
	for _, file := range files {
		if file.Path == options.output.effective {
			continue
		}
		fmt.Fprintf(&published, "-- %s %04o --\n%s", file.Path, file.Mode, file.Data)
	}
	raw, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	var identity blueprintEffective
	if err := json.Unmarshal(raw, &identity); err != nil {
		t.Fatal(err)
	}
	blueprint, _, err := renderBlueprint(identity, "nas.test", "nas_admin", blueprintManifest{})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&published, "-- Authentik blueprint --\n%s", blueprint)
	placeholders := strings.NewReplacer(
		options.systemd.appRoot, installedApps,
		filepath.Dir(options.systemd.appRoot), "@ROOT@",
		options.systemd.compose.podman, "/bin/podman",
		options.systemd.runner, "/bin/nas-v2",
	)
	got := regexp.MustCompile("[0-9a-f]{64}").ReplaceAllString(placeholders.Replace(published.String()), "@SHA256@")

	golden := filepath.Join(applianceFixture, "published.golden")
	if os.Getenv("NAS_V2_UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	gotLines, wantLines := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i := range min(len(gotLines), len(wantLines)) {
		if gotLines[i] != wantLines[i] {
			t.Fatalf("projection differs at golden line %d:\n got %s\nwant %s", i+1, gotLines[i], wantLines[i])
		}
	}
	if len(gotLines) != len(wantLines) {
		t.Fatalf("projection has %d lines, want %d", len(gotLines), len(wantLines))
	}
}
