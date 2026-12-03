package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupNativeDumpPersistsBeforeStartAndCleansFailedRuntime(t *testing.T) {
	root := t.TempDir()
	artifact := filepath.Join(root, "staging", "export")
	inventory := backupInventory{SchemaVersion: 1, Resources: []backupResource{
		{
			ID: "data", Path: "/srv/data", Consistency: "native-dump",
			NativeDump: &nativeDump{PreparationService: "export", PreparationUnit: "nas-v2-export.service",
				ArtifactResource: "export", ArtifactPath: artifact},
		},
	}}
	runtime := backupRuntime{
		inventory: filepath.Join(root, "inventory.json"), state: filepath.Join(root, "state.json"),
		paths: filepath.Join(root, "paths"), staging: filepath.Dir(artifact), systemctl: filepath.Join(root, "systemctl"),
	}
	raw, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	selected := filepath.Join(root, "selected.json")
	if err := os.WriteFile(selected, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(selected, runtime.inventory); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_TEST_BACKUP_STATE", runtime.state)
	t.Setenv("NAS_TEST_BACKUP_ARTIFACT", artifact)
	t.Setenv("NAS_TEST_BACKUP_LOG", filepath.Join(root, "log"))
	t.Setenv("NAS_TEST_BACKUP_FAIL", "yes")
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$NAS_TEST_BACKUP_LOG"
test "$2" = nas-v2-export.service
case "$1" in
restart)
  grep -q '"preparationUnit": "nas-v2-export.service"' "$NAS_TEST_BACKUP_STATE"
  printf '%s\n' prepared > "$NAS_TEST_BACKUP_ARTIFACT/data"
  test "$NAS_TEST_BACKUP_FAIL" = no
  ;;
stop)
  test -f "$NAS_TEST_BACKUP_ARTIFACT/data"
  ;;
esac
`
	if err := os.WriteFile(runtime.systemctl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.prepare(t.Context()); err == nil || !strings.Contains(err.Error(), "native backup command failed") {
		t.Fatalf("expected a failed dump job, got %v", err)
	}
	for _, path := range []string{artifact, runtime.state, runtime.paths} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed preparation left %s: %v", path, err)
		}
	}

	t.Setenv("NAS_TEST_BACKUP_FAIL", "no")
	result, err := runtime.prepare(t.Context())
	if err != nil || len(result.Paths) != 1 || result.Paths[0] != artifact {
		t.Fatalf("unexpected native dump result: %+v, %v", result, err)
	}
	if _, err := runtime.prepare(t.Context()); err == nil || !strings.Contains(err.Error(), "cleanup is required") {
		t.Fatalf("expected retained cleanup requirement, got %v", err)
	}
	if _, err := runtime.clean(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(artifact); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("artifact remains after cleanup: %v", err)
	}
	log, err := os.ReadFile(filepath.Join(root, "log"))
	if err != nil {
		t.Fatal(err)
	}
	want := "restart nas-v2-export.service\nstop nas-v2-export.service\nrestart nas-v2-export.service\nstop nas-v2-export.service\n"
	if string(log) != want {
		t.Fatalf("unexpected preparation and cleanup order: %s", log)
	}
}

func TestBackupCleanupTouchesOnlyOwnedSnapshotsAndCheckpointsCompletedWork(t *testing.T) {
	root := t.TempDir()
	runtime := backupRuntime{state: filepath.Join(root, "state.json"), paths: filepath.Join(root, "paths"),
		zfs: filepath.Join(root, "zfs"), staging: filepath.Join(root, "staging")}
	t.Setenv("NAS_TEST_BACKUP_LOG", filepath.Join(root, "log"))
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$NAS_TEST_BACKUP_LOG"
test "$1" = destroy
test "$2" = tank/data@nas-v2-restic-good
`
	if err := os.WriteFile(runtime.zfs, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	state := backupRuntimeState{SchemaVersion: 1, Snapshots: []backupSnapshot{
		{Dataset: "tank/data", Name: "operator-snapshot"},
		{Dataset: "tank/data", Name: "nas-v2-restic-good"},
	}, NativeDumps: []stagedNativeDump{}}
	if err := runtime.persist(state); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runtime.clean(t.Context()); err == nil || !strings.Contains(err.Error(), "unowned snapshot") {
			t.Fatalf("expected cleanup to retain foreign snapshot, got %v", err)
		}
	}
	remaining, _, err := runtime.readState()
	if err != nil || len(remaining.Snapshots) != 1 || remaining.Snapshots[0] != state.Snapshots[0] {
		t.Fatalf("completed state was not checkpointed: %+v, %v", remaining, err)
	}
	log, err := os.ReadFile(filepath.Join(root, "log"))
	if err != nil || string(log) != "destroy tank/data@nas-v2-restic-good\n" {
		t.Fatalf("unexpected ZFS operations: %q, %v", log, err)
	}
}
