package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdReconcileRestoresCommittedBytesAndActiveUnitAfterFailedStateSync(t *testing.T) {
	root := t.TempDir()
	args := reconcileArgs{
		manifest: filepath.Join(root, "manifest.json"), projection: filepath.Join(root, "current"),
		state: filepath.Join(root, "state.json"), systemd: filepath.Join(root, "runtime"),
		quadlet: filepath.Join(root, "quadlet"), systemctl: filepath.Join(root, "systemctl"),
	}
	running := filepath.Join(root, "running")
	t.Setenv("NAS_TEST_SYSTEMD_RUNNING", running)
	t.Setenv("NAS_TEST_SYSTEMD_LINKS", args.systemd)
	script := `#!/bin/sh
set -eu
case "$1" in
is-active)
    if test -f "$NAS_TEST_SYSTEMD_RUNNING"; then
        echo active
    else
        echo inactive
        exit 3
    fi ;;
restart|start) cat "$NAS_TEST_SYSTEMD_LINKS/$2" > "$NAS_TEST_SYSTEMD_RUNNING" ;;
stop) rm -f "$NAS_TEST_SYSTEMD_RUNNING" ;;
esac
`
	if err := os.WriteFile(args.systemctl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	const unit = "nas-v2-test.service"
	makeGeneration := func(version string) string {
		t.Helper()
		projection := filepath.Join(root, "generations", version, "systemd")
		if err := os.MkdirAll(projection, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projection, unit), []byte(version), 0o600); err != nil {
			t.Fatal(err)
		}
		return projection
	}
	selectProjection := func(projection, fingerprint string) {
		t.Helper()
		if err := replaceGenerationLink(args.projection, projection, syncArtifactDirectory); err != nil {
			t.Fatal(err)
		}
		manifest := reconcileManifest{
			reconcileLifecycle: reconcileLifecycle{SchemaVersion: 1, OwnedUnits: []string{unit}, StartUnits: []string{unit},
				StopUnits: []string{}, ReadinessUnits: []string{}, ReadinessOwners: map[string]string{}, Fingerprints: map[string]string{unit: fingerprint}},
			Links:        []reconcileLink{{Target: unit, Source: filepath.Join(projection, unit)}},
			QuadletLinks: []reconcileLink{},
		}
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(args.manifest, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	original := makeGeneration("old")
	next := makeGeneration("new")
	selectProjection(original, "old")
	if _, err := reconcileSystemd(t.Context(), args, writeReconcileState); err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(args.state)
	if err != nil {
		t.Fatal(err)
	}
	previous = append(previous, ' ', '\n')
	if err := os.WriteFile(args.state, previous, 0o600); err != nil {
		t.Fatal(err)
	}
	selectProjection(next, "new")
	_, err = reconcileSystemd(t.Context(), args, func(path string, raw []byte) error {
		if err := writeReconcileState(path, raw); err != nil {
			t.Fatal(err)
		}
		return errors.New("simulated post-rename sync failure")
	})
	if err == nil || !strings.Contains(err.Error(), "simulated post-rename sync failure") || strings.Contains(err.Error(), "manual recovery") {
		t.Fatalf("expected a recovered commit failure, got %v", err)
	}
	link, err := os.Readlink(filepath.Join(args.systemd, unit))
	if err != nil || link != filepath.Join(original, unit) {
		t.Fatalf("runtime link was not restored: %q, %v", link, err)
	}
	run, err := os.ReadFile(running)
	if err != nil || string(run) != "old" {
		t.Fatalf("previous unit was not restarted: %q, %v", run, err)
	}
	restored, err := os.ReadFile(args.state)
	if err != nil || !bytes.Equal(previous, restored) {
		t.Fatalf("previous state bytes were not restored: %q, %v", restored, err)
	}
}
