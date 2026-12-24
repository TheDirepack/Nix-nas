package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func TestRuntimeProjectionTargetsAndAffectedUnits(t *testing.T) {
	for _, tc := range []struct {
		target, unit string
		quadlet      bool
	}{
		{"demo.service", "demo.service", false},
		{"nas-v2-source-demo.path", "nas-v2-source-demo.path", false},
		{"demo.service.d/50-nas-v2.conf", "demo.service", false},
		{"nas-v2-demo.container", "nas-v2-demo.service", true},
		{"nas-v2-net-demo.network", "nas-v2-demo.service", true},
		{"nas-protected-services.target.d/50-nas-v2.conf", "nas-protected-services.target", false},
		{"nas-v2-demo.service", "nas-v2-demo.service", false},
		{"sshd.service", "", false},
		{"sshd.service.d/50-nas-v2.conf", "", false},
		{"caddy.service.d/50-nas-v2.conf", "", false},
		{"nas-unlock-api.service.d/50-nas-v2.conf", "", false},
		{"nas-protected-services.target", "", false},
		{"../escape.service", "", false},
		{"bad.container", "", true},
	} {
		t.Run(tc.target, func(t *testing.T) {
			runtime := runtimeProjection{path: t.TempDir(), quadlet: tc.quadlet}
			target, err := runtime.target(tc.target)
			if tc.unit == "" {
				if err == nil {
					t.Fatalf("unsafe target accepted: %s", target)
				}
				return
			}
			if err != nil || target != filepath.Join(runtime.path, tc.target) {
				t.Fatalf("target = %q, error = %v", target, err)
			}
			unit, err := unitplan.AffectedUnit(tc.target, tc.quadlet)
			if err != nil || unit != tc.unit {
				t.Fatalf("unit = %q, want %q: %v", unit, tc.unit, err)
			}
		})
	}
}

func TestGeneratedSourceMustBeInSelectedGeneration(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "demo.service")
	outside := filepath.Join(t.TempDir(), "external.service")
	for _, path := range []string{source, outside} {
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := resolveGeneratedFile(source, []string{root}); err != nil || got != source {
		t.Fatalf("selected file = %q: %v", got, err)
	}
	link := filepath.Join(root, "escape.service")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{outside, link} {
		if got, err := resolveGeneratedFile(path, []string{root}); err == nil || !strings.Contains(err.Error(), "outside V2 systemd generation") {
			t.Fatalf("escaped source accepted as %q: %v", got, err)
		}
	}
}

func TestReconcileRefusesApplianceUnits(t *testing.T) {
	for unit, want := range map[string]bool{
		"demo.service": true, "authentik.service": false, "nas-v2-demo.service": true,
		"sshd.service": false, "caddy.service": false, "nas-protected-services.target": false, "systemd-logind.service": false,
	} {
		if unitplan.Ownable(unit) != want {
			t.Errorf("reconcileOwnable(%q) = %v", unit, !want)
		}
	}
	for _, field := range []string{"ownedUnits", "startUnits", "stopUnits", "readinessUnits"} {
		lifecycle := unitplan.Lifecycle{}
		switch field {
		case "ownedUnits":
			lifecycle.OwnedUnits = []string{"sshd.service"}
		case "startUnits":
			lifecycle.StartUnits = []string{"caddy.service"}
		case "stopUnits":
			lifecycle.StopUnits = []string{"nas-unlock-api.service"}
		default:
			lifecycle.ReadinessUnits = []string{"firewalld.service"}
		}
		if _, err := lifecycle.Sets(); err == nil {
			t.Errorf("%s named an appliance unit", field)
		}
	}
	if _, err := (unitplan.Lifecycle{Fingerprints: map[string]string{"sshd.service": "x"}}).Sets(); err == nil {
		t.Error("fingerprint named an appliance unit")
	}
	if _, err := (unitplan.Lifecycle{ReadinessOwners: map[string]string{"nas-v2-ready-demo.service": "sshd.service"}}).Sets(); err == nil {
		t.Error("readiness owner named an appliance unit")
	}
	projector := systemdProjector{}
	projector.effective.Derived.Runtime = map[string]struct{ OwnerUnit string }{"demo": {"sshd.service"}, "ok": {"demo.service"}}
	if _, err := projector.owner("demo"); err == nil {
		t.Error("projection owner was an appliance unit")
	}
	if owner, err := projector.owner("ok"); err != nil || owner != "demo.service" {
		t.Errorf("owner = %q, %v", owner, err)
	}
}
