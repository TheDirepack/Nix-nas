package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func systemdReconcileFixture(t *testing.T, systemctl string) reconcileArgs {
	t.Helper()
	root := t.TempDir()
	args := reconcileArgs{
		manifest: filepath.Join(root, "manifest.json"), projection: filepath.Join(root, "projection"),
		state: filepath.Join(root, "state.json"), systemd: filepath.Join(root, "runtime"),
		quadlet: filepath.Join(root, "quadlet"), systemctl: filepath.Join(root, "systemctl"),
	}
	unit := "nas-v2-demo.service"
	if err := os.Mkdir(args.projection, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(args.projection, unit)
	if err := os.WriteFile(source, []byte("[Service]\nExecStart=/bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := reconcileManifest{
		reconcileLifecycle: reconcileLifecycle{
			SchemaVersion: 1, OwnedUnits: []string{unit}, StartUnits: []string{unit}, StopUnits: []string{},
			ReadinessUnits: []string{}, ReadinessOwners: map[string]string{}, Fingerprints: map[string]string{},
		},
		Links:        []reconcileLink{{Target: unit, Source: source}},
		QuadletLinks: []reconcileLink{},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args.manifest, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args.systemctl, []byte("#!/bin/sh\nset -eu\n"+systemctl), 0o700); err != nil {
		t.Fatal(err)
	}
	return args
}

func assertReconcilePathAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected %s to be absent, stat error = %v", path, err)
	}
}

func TestSystemdSnapshotRequiresStableRecognizedState(t *testing.T) {
	for _, tc := range []struct {
		code     int
		output   string
		accepted bool
	}{
		{1, "", false}, {3, "", false}, {0, "", false}, {1, "inactive", false},
		{3, "garbled", false}, {3, "activating", false}, {3, "deactivating", false},
		{0, "reloading", false}, {0, "refreshing", false}, {0, "active", true},
		{3, "inactive", true}, {3, "failed", true}, {4, "unknown", true},
	} {
		code := strconv.Itoa(tc.code)
		t.Run(code+"/"+tc.output, func(t *testing.T) {
			t.Setenv("NAS_TEST_STATUS", code)
			t.Setenv("NAS_TEST_OUTPUT", tc.output)
			log := filepath.Join(t.TempDir(), "systemctl.log")
			t.Setenv("NAS_TEST_LOG", log)
			args := systemdReconcileFixture(t, `
printf '%s\n' "$1" >> "$NAS_TEST_LOG"
if [ "$1" = is-active ]; then
    printf '%s\n' "$NAS_TEST_OUTPUT"
    exit "$NAS_TEST_STATUS"
fi
`)
			_, err := reconcileSystemd(t.Context(), args, writeReconcileState)
			if tc.accepted {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(args.state); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(args.state); err != nil {
					t.Fatal(err)
				}
				if _, err := reconcileSystemd(t.Context(), args, func(string, []byte) error {
					return errors.New("commit failed")
				}); err == nil || !strings.Contains(err.Error(), "commit failed") {
					t.Fatalf("failed commit returned %v", err)
				}
				calls, err := os.ReadFile(log)
				wantRestarts := 2
				if tc.output == "active" {
					wantRestarts++
				}
				if err != nil || strings.Count(string(calls), "restart\n") != wantRestarts {
					t.Fatalf("expected %d restarts, got %s (%v)", wantRestarts, calls, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "snapshot stable systemd state") {
				t.Fatalf("invalid snapshot returned %v", err)
			}
			assertReconcilePathAbsent(t, args.state)
			assertReconcilePathAbsent(t, filepath.Join(args.systemd, "nas-v2-demo.service"))
			calls, err := os.ReadFile(log)
			if err != nil || string(calls) != "is-active\n" {
				t.Fatalf("unexpected systemctl calls: %s (%v)", calls, err)
			}
		})
	}
}

func TestSystemdReconcileRejectsChangedSnapshotBeforeMutation(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "queried")
	t.Setenv("NAS_TEST_QUERY", marker)
	args := systemdReconcileFixture(t, `
if [ "$1" != is-active ]; then
    touch "${NAS_TEST_QUERY}.mutated"
    exit 1
fi
if [ -f "$NAS_TEST_QUERY" ]; then
    echo active
else
    touch "$NAS_TEST_QUERY"
    echo inactive
    exit 3
fi
`)
	if _, err := reconcileSystemd(t.Context(), args, writeReconcileState); err == nil ||
		!strings.Contains(err.Error(), "state changed before mutation") {
		t.Fatalf("changed snapshot returned %v", err)
	}
	assertReconcilePathAbsent(t, marker+".mutated")
	assertReconcilePathAbsent(t, args.state)
	assertReconcilePathAbsent(t, filepath.Join(args.systemd, "nas-v2-demo.service"))
}

func TestSystemdReconcileRemovesFailedFirstStatePublication(t *testing.T) {
	running := filepath.Join(t.TempDir(), "running")
	t.Setenv("NAS_TEST_SYSTEMD_RUNNING", running)
	args := systemdReconcileFixture(t, `
case "$1" in
is-active)
    if [ -f "$NAS_TEST_SYSTEMD_RUNNING" ]; then
        echo active
    else
        echo inactive
        exit 3
    fi ;;
start|restart) touch "$NAS_TEST_SYSTEMD_RUNNING" ;;
stop) rm -f "$NAS_TEST_SYSTEMD_RUNNING" ;;
esac
`)
	_, err := reconcileSystemd(t.Context(), args, func(path string, raw []byte) error {
		if err := writeReconcileState(path, raw); err != nil {
			return err
		}
		return errors.New("simulated state sync failure")
	})
	if err == nil || !strings.Contains(err.Error(), "simulated state sync failure") {
		t.Fatalf("failed publication returned %v", err)
	}
	assertReconcilePathAbsent(t, args.state)
	assertReconcilePathAbsent(t, running)
	assertReconcilePathAbsent(t, filepath.Join(args.systemd, "nas-v2-demo.service"))
}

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
