package reconcile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func TestGenerationPathDoesNotCountAsAChange(t *testing.T) {
	root := t.TempDir()
	var hashes []string
	for _, name := range []string{"one", "two"} {
		generation := filepath.Join(root, name)
		if err := os.MkdirAll(generation, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(generation, "nas-v2-vm.service")
		if err := os.WriteFile(path, []byte("[Service]\nExecStart=/bin/nas-v2 vm-start --config "+generation+"/descriptors/vm.json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		hash, err := generatedFileHash(path, []string{filepath.Join(root, "two"), filepath.Join(root, "one")})
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, hash)
	}
	if hashes[0] != hashes[1] {
		t.Fatal("the same unit in another generation must not restart its service")
	}
}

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
