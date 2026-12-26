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

	"github.com/TheDirepack/Nix-nas/go/internal/apply"
	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/authentik"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

const applianceFixture = "testdata/appliance"

const installedApps = "/var/lib/nas-control/apps"

// referenceAppliance compiles testdata/appliance and returns the options that
// project it. Real systemd, Quadlet and Caddy validators are used when installed.
func referenceAppliance(t *testing.T) (apply.Apply, map[string]any) {
	t.Helper()
	return projectedAppliance(t, func(_, root string) error { return os.CopyFS(root, os.DirFS(applianceFixture)) })
}

// projectedAppliance does the same with the files that install writes: the
// desired state at desired, and the sources of the applications below root/apps.
func projectedAppliance(t *testing.T, install func(desired, root string) error) (apply.Apply, map[string]any) {
	t.Helper()
	root, desired, schema, _ := applyCLIFixture(t)
	if err := install(desired, root); err != nil {
		t.Fatal(err)
	}
	apps := filepath.Join(root, "apps")
	platform := filepath.Join(root, "platform.json")
	if err := os.WriteFile(platform, []byte(`{"schemaVersion":1,"capabilities":{"kvm":true},"publicHost":"nas.test:8443",
		"networks":{"vpn":{"zone":"nas-vpn","id":2,"ssh":true}},
		"accelerators":{"AMD":{"selectors":[{"type":"device","value":"/dev/dri/renderD128"}]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_V2_PLATFORM", platform)
	t.Setenv("NAS_V2_SCHEMA", schema)
	t.Setenv("NAS_V2_FIREWALLD_ENABLED", "1")
	t.Setenv("NAS_V2_VLAN_PARENT", "eno2")
	t.Setenv("NAS_V2_VIRT_XML_VALIDATE_BIN", v2TestExecutable(t, "true"))

	options := apply.Installed()
	accept := v2TestExecutable(t, "true")
	options.Validators.Quadlet = cmp.Or(os.Getenv("NAS_V2_QUADLET_GENERATOR_BIN"), "/usr/lib/systemd/system-generators/podman-system-generator")
	if _, err := os.Stat(options.Validators.Quadlet); err != nil {
		options.Validators.Quadlet = accept
	} else if analyzer, err := exec.LookPath("systemd-analyze"); err == nil {
		options.Validators.Analyzer = analyzer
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
		options.Caddy.Executable = caddy
	}
	options.Systemd.Runner = accept
	options.Systemd.Systemctl = "/bin/systemctl"
	options.Systemd.Podman = "/bin/podman"
	options.Systemd.Virsh = "/bin/virsh"
	snapshot, err := desiredstate.Read(desired)
	if err != nil {
		t.Fatal(err)
	}
	effective, _, err := apply.Compile(snapshot, options.Options, options.Tolerate(&unitplan.State{}))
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
	files, err := apply.Files(t.Context(), options, effective)
	if err != nil {
		t.Fatal(err)
	}
	var published strings.Builder
	for _, file := range files {
		if file.Path == options.Output.Effective {
			continue
		}
		fmt.Fprintf(&published, "-- %s %04o --\n%s", file.Path, file.Mode, file.Data)
	}
	raw, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	var identity authentik.State
	if err := json.Unmarshal(raw, &identity); err != nil {
		t.Fatal(err)
	}
	blueprint, _, err := authentik.Render(identity, "nas.test", authentik.Manifest{})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&published, "-- Authentik blueprint --\n%s", blueprint)
	placeholders := strings.NewReplacer(
		options.Systemd.AppRoot, installedApps,
		filepath.Dir(options.Systemd.AppRoot), "@ROOT@",
		options.Systemd.Runner, "/bin/nas-v2",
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

// The VLAN of an application that does not run has no parent interface.
func TestAnIdleVLANApplicationDoesNotStopTheOthers(t *testing.T) {
	options, effective := referenceAppliance(t)
	mutateDocument(t, effective, "services/desk/network", fields{"mode": "isolated", "vlanId": 42})
	options.VLANParent = ""
	options.Systemd.Skipped["desk"] = "its GPU is missing"
	options.Systemd.Skipped["camera"] = "its device is missing"
	if _, err := apply.Files(t.Context(), options, effective); err != nil {
		t.Errorf("left out: %v", err)
	}
	clear(options.Systemd.Skipped)
	mutateDocument(t, effective, "services/desk/enabled", false)
	mutateDocument(t, effective, "services/camera/enabled", false)
	if _, err := apply.Files(t.Context(), options, effective); err != nil {
		t.Errorf("disabled: %v", err)
	}
}

// The port of an application that is left out can belong to a service of the NAS
// now, so neither Caddy nor the firewall may lead to it. The compiler leaves out
// console, the unit projection finds that media is broken, and photos needs
// console. office and the session desk need photos.
func TestApplicationsLeftOutOpenNothing(t *testing.T) {
	options, effective := referenceAppliance(t)
	caddy, portal := options.Output.Paths()[2], options.Output.Paths()[3]
	openings := func() string {
		t.Helper()
		files, err := apply.Files(t.Context(), options, effective)
		if err != nil {
			t.Fatal(err)
		}
		var opened strings.Builder
		for _, file := range files {
			if strings.HasPrefix(file.Path, options.Output.Firewalld) || file.Path == *caddy || file.Path == *portal {
				opened.Write(file.Data)
			}
		}
		return opened.String()
	}
	before := openings()
	options.Systemd.Skipped["console"] = "its port is taken"
	options.Systemd.Tolerated = func(id string) bool { return true }
	mutateDocument(t, effective, "services/media/runtime/source", "/nonexistent/compose.yaml")
	after := openings()
	for _, opening := range []string{"9090", "9300", "9200", "9001", "8090", `"id": "console.main"`, appmodel.SignInBridge} {
		if !strings.Contains(before, opening) || strings.Contains(after, opening) {
			t.Errorf("%s: opened normally %v, opened when left out %v", opening, strings.Contains(before, opening), strings.Contains(after, opening))
		}
	}
}
