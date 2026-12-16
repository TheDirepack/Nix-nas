package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
			unit, err := runtime.unit(tc.target)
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

func TestReconcileSystemctlHonorsCommandTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "systemctl")
	script := "#!/bin/sh\nset -eu\ntest \"$1\" = restart\ntest \"$2\" = dependent.service\nexec sleep 0.2\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	systemctl := reconcileSystemctl(path)
	if err := systemctl.checked(t.Context(), 20*time.Millisecond, "restart", "dependent.service"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("short timeout error = %v", err)
	}
	if err := systemctl.checked(t.Context(), 5*time.Second, "restart", "dependent.service"); err != nil {
		t.Fatalf("larger budget failed: %v", err)
	}
}
