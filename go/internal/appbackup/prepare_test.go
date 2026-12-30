package appbackup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
)

func TestBackupNativeDumpPersistsBeforeStartAndCleansFailedRuntime(t *testing.T) {
	root := t.TempDir()
	artifact := filepath.Join(root, "staging", "export")
	inventory := backupInventory{SchemaVersion: 1, Resources: []backupResource{
		{
			ID: "data", Path: "/srv/data", Consistency: "native-dump",
			NativeDump: &NativeDump{PreparationService: "export", PreparationUnit: "nas-v2-export.service",
				ArtifactResource: "export", ArtifactPath: artifact},
		},
	}}
	runtime := Runtime{
		Inventory: filepath.Join(root, "inventory.json"), State: filepath.Join(root, "state.json"),
		Paths: filepath.Join(root, "paths"), Staging: filepath.Dir(artifact), Systemctl: filepath.Join(root, "systemctl"),
	}
	raw, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	selected := filepath.Join(root, "selected.json")
	if err := os.WriteFile(selected, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(selected, runtime.Inventory); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_TEST_BACKUP_STATE", runtime.State)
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
	if err := os.WriteFile(runtime.Systemctl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := prepareAndClean(t.Context(), runtime); err == nil || !strings.Contains(err.Error(), "native backup command failed") {
		t.Fatalf("expected a failed dump job, got %v", err)
	}
	for _, path := range []string{artifact, runtime.State, runtime.Paths} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed preparation left %s: %v", path, err)
		}
	}

	t.Setenv("NAS_TEST_BACKUP_FAIL", "no")
	result, err := runtime.prepare(t.Context())
	if err != nil || len(result.Paths) != 1 || result.Paths[0] != (preparedPath{Source: artifact, Target: artifact}) {
		t.Fatalf("unexpected native dump result: %+v, %v", result, err)
	}
	// A cleanup that did not happen must not stop the next backup.
	if result, err := runtime.prepare(t.Context()); err != nil || len(result.NativeDumps) != 1 {
		t.Fatalf("second preparation: %+v, %v", result, err)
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
	want := "restart nas-v2-export.service\nstop nas-v2-export.service\nrestart nas-v2-export.service\nrestart nas-v2-export.service\nstop nas-v2-export.service\n"
	if string(log) != want {
		t.Fatalf("unexpected preparation and cleanup order: %s", log)
	}
}

func TestBackupCleanupTouchesOnlyOwnedSnapshotsAndCheckpointsCompletedWork(t *testing.T) {
	root := t.TempDir()
	runtime := Runtime{State: filepath.Join(root, "state.json"), Paths: filepath.Join(root, "paths"),
		StorageTools: root, Staging: filepath.Join(root, "staging")}
	t.Setenv("NAS_TEST_BACKUP_LOG", filepath.Join(root, "log"))
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$NAS_TEST_BACKUP_LOG"
test "$1" = destroy
test "$2" = tank/data@nas-v2-restic-1-1
`
	if err := os.WriteFile(filepath.Join(root, "zfs"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	state := runtimeState{SchemaVersion: 1, Snapshots: []backupSnapshot{
		{Dataset: "tank/data", Name: "operator-snapshot"},
		{Dataset: "tank/data", Name: "nas-v2-restic-1-1"},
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
	if err != nil || string(log) != "destroy tank/data@nas-v2-restic-1-1\n" {
		t.Fatalf("unexpected ZFS operations: %q, %v", log, err)
	}
}

func backupFixture(t *testing.T) Runtime {
	t.Helper()
	root := t.TempDir()
	return Runtime{
		Inventory: filepath.Join(root, "inventory.json"), State: filepath.Join(root, "state.json"),
		Paths: filepath.Join(root, "paths"), Staging: filepath.Join(root, "staging"),
		StorageTools: writeStorageTools(t, "zfs", "exit 1\n"), Systemctl: v2TestExecutable(t, "true"),
	}
}

func backupResourceFixture(runtime Runtime, id string) backupResource {
	return backupResource{
		ID: id, Path: "/srv/" + id, Consistency: "native-dump",
		NativeDump: &NativeDump{PreparationService: id, PreparationUnit: "nas-v2-" + id + ".service",
			ArtifactResource: id, ArtifactPath: filepath.Join(runtime.Staging, id)},
	}
}

func setBackupInventory(t *testing.T, runtime Runtime, resources ...backupResource) {
	t.Helper()
	if resources == nil {
		resources = []backupResource{}
	}
	raw, err := json.Marshal(backupInventory{SchemaVersion: 1, Resources: resources})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runtime.Inventory, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeBackupTool(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backup-tool")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeStorageTools(t *testing.T, name, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nset -eu\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func backupPathsAbsent(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("unexpected path %q: %v", path, err)
		}
	}
}

func TestBackupRuntimeRejectsUnsafeStagingPaths(t *testing.T) {
	for _, name := range []string{"root", "nested", "outside", "linked root", "linked artifact"} {
		t.Run(name, func(t *testing.T) {
			runtime := backupFixture(t)
			outside := t.TempDir()
			outsideArtifact := filepath.Join(outside, "export")
			if err := os.Mkdir(outsideArtifact, 0o700); err != nil {
				t.Fatal(err)
			}
			sentinel := filepath.Join(outsideArtifact, "dump")
			if err := os.WriteFile(sentinel, []byte("preserve"), 0o600); err != nil {
				t.Fatal(err)
			}
			resource := backupResourceFixture(runtime, "export")
			switch name {
			case "root":
				resource.NativeDump.ArtifactPath = runtime.Staging
			case "nested":
				resource.NativeDump.ArtifactPath = filepath.Join(runtime.Staging, "export", "dump")
			case "outside":
				resource.NativeDump.ArtifactPath = outsideArtifact
			case "linked root":
				if err := os.Symlink(outside, runtime.Staging); err != nil {
					t.Fatal(err)
				}
			case "linked artifact":
				if err := os.Mkdir(runtime.Staging, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outsideArtifact, resource.NativeDump.ArtifactPath); err != nil {
					t.Fatal(err)
				}
			}
			setBackupInventory(t, runtime, resource)
			marker := filepath.Join(outside, "job-ran")
			t.Setenv("NAS_TEST_BACKUP_MARKER", marker)
			runtime.Systemctl = writeBackupTool(t, "touch \"$NAS_TEST_BACKUP_MARKER\"\n")
			if err := prepareAndClean(t.Context(), runtime); err == nil {
				t.Fatal("unsafe path accepted")
			}
			raw, err := os.ReadFile(sentinel)
			if err != nil || string(raw) != "preserve" {
				t.Fatalf("outside data was changed: %q, %v", raw, err)
			}
			backupPathsAbsent(t, marker, runtime.State, runtime.Paths)
			if name == "linked artifact" {
				return
			}
			state := runtimeState{SchemaVersion: 1, Snapshots: []backupSnapshot{},
				NativeDumps: []stagedNativeDump{{NativeDump: *resource.NativeDump, Source: resource.ID}}}
			if err := runtime.persist(state); err != nil {
				t.Fatal(err)
			}
			if _, err := runtime.clean(t.Context()); err == nil {
				t.Fatal("cleanup accepted unsafe state")
			}
			retained, _, err := runtime.readState()
			if err != nil || !reflect.DeepEqual(retained, state) {
				t.Fatalf("cleanup did not retain obligations: %+v: %v", retained, err)
			}
			raw, err = os.ReadFile(sentinel)
			if err != nil || string(raw) != "preserve" {
				t.Fatalf("cleanup changed outside data: %q, %v", raw, err)
			}
		})
	}
}

func TestBackupRuntimePreservesApplianceStaging(t *testing.T) {
	runtime := backupFixture(t)
	const reserved = "authentik-database"
	resource := backupResourceFixture(runtime, reserved)
	if err := os.MkdirAll(resource.NativeDump.ArtifactPath, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(resource.NativeDump.ArtifactPath, "dump")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	setBackupInventory(t, runtime, resource)
	if err := prepareAndClean(t.Context(), runtime); err == nil || !strings.Contains(err.Error(), "belongs to the appliance") {
		t.Fatalf("expected reserved path error, got %v", err)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "keep" {
		t.Fatalf("reserved staging data changed: %q %v", data, err)
	}
}

func TestBackupRuntimeRejectsInvalidAndIncompleteDumpJobs(t *testing.T) {
	for _, tc := range []struct{ name, unit, job, want string }{
		{"invalid unit", "--help", "", "invalid compiled native-dump job mapping"},
		{"empty job", "nas-v2-export.service", "", "without producing data"},
		{"replaced artifact", "nas-v2-export.service", `rmdir "$NAS_TEST_ARTIFACT"; ln -s "$NAS_TEST_OUTSIDE" "$NAS_TEST_ARTIFACT"`, "symlink"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime := backupFixture(t)
			resource := backupResourceFixture(runtime, "export")
			resource.NativeDump.PreparationUnit = tc.unit
			artifact := resource.NativeDump.ArtifactPath
			if err := os.MkdirAll(artifact, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(artifact, "stale"), []byte("old dump"), 0o600); err != nil {
				t.Fatal(err)
			}
			outside := t.TempDir()
			if err := os.WriteFile(filepath.Join(outside, "private"), []byte("never include"), 0o600); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(outside, "job-ran")
			t.Setenv("NAS_TEST_ARTIFACT", artifact)
			t.Setenv("NAS_TEST_OUTSIDE", outside)
			t.Setenv("NAS_TEST_BACKUP_MARKER", marker)
			script := `printf '%s\n' "$1" >> "$NAS_TEST_BACKUP_MARKER"
if [ "$1" = restart ]; then
  test ! -e "$NAS_TEST_ARTIFACT/stale"
  ` + tc.job + `
fi
`
			runtime.Systemctl = writeBackupTool(t, script)
			setBackupInventory(t, runtime, resource)
			if err := prepareAndClean(t.Context(), runtime); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("prepare error = %v, want %q", err, tc.want)
			}
			backupPathsAbsent(t, runtime.State, runtime.Paths)
			if tc.name == "invalid unit" {
				backupPathsAbsent(t, marker)
				return
			}
			backupPathsAbsent(t, artifact)
			raw, err := os.ReadFile(marker)
			if err != nil || string(raw) != "restart\nstop\n" {
				t.Fatalf("job order = %q: %v", raw, err)
			}
			if _, err := os.Stat(filepath.Join(outside, "private")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestBackupCleanupAcceptsTheUnitOfARemovedApplication(t *testing.T) {
	runtime := backupFixture(t)
	resource := backupResourceFixture(runtime, "export")
	if err := os.MkdirAll(resource.NativeDump.ArtifactPath, 0o700); err != nil {
		t.Fatal(err)
	}
	state := runtimeState{SchemaVersion: 1, Snapshots: []backupSnapshot{},
		NativeDumps: []stagedNativeDump{{NativeDump: *resource.NativeDump, Source: resource.ID}}}
	if err := runtime.persist(state); err != nil {
		t.Fatal(err)
	}
	runtime.Systemctl = writeBackupTool(t, "echo 'Unit not loaded.' >&2\nexit 5\n")
	if _, err := runtime.clean(t.Context()); err != nil {
		t.Fatal(err)
	}
	backupPathsAbsent(t, resource.NativeDump.ArtifactPath, runtime.State)
}

func TestBackupRuntimeRetainsPendingWriterAcrossFailures(t *testing.T) {
	for _, mode := range []string{"stop fails", "parent deadline", "cleanup canceled"} {
		t.Run(mode, func(t *testing.T) {
			runtime := backupFixture(t)
			resource := backupResourceFixture(runtime, "export")
			artifact := resource.NativeDump.ArtifactPath
			t.Setenv("NAS_TEST_ARTIFACT", artifact)
			t.Setenv("NAS_TEST_BACKUP_MODE", mode)
			t.Setenv("NAS_TEST_BACKUP_STATE", runtime.State)
			runtime.Systemctl = writeBackupTool(t, `
grep -q '"source": "export"' "$NAS_TEST_BACKUP_STATE"
if [ "$1" = restart ]; then
  printf 'partial' > "$NAS_TEST_ARTIFACT/dump"
  if [ "$NAS_TEST_BACKUP_MODE" = "parent deadline" ]; then
    exec sleep 10
  fi
  exit 1
fi
test -f "$NAS_TEST_ARTIFACT/dump"
test "$NAS_TEST_BACKUP_MODE" = retry
`)
			setBackupInventory(t, runtime, resource)
			want := runtimeState{SchemaVersion: 1, Snapshots: []backupSnapshot{},
				NativeDumps: []stagedNativeDump{{NativeDump: *resource.NativeDump, Source: resource.ID}}}
			if mode == "cleanup canceled" {
				if err := os.MkdirAll(artifact, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(artifact, "dump"), []byte("partial"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := runtime.persist(want); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(runtime.Paths, []byte("stale"), 0o600); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if _, err := runtime.clean(ctx); !errors.Is(err, context.Canceled) {
					t.Fatalf("cleanup error = %v", err)
				}
				if _, err := os.Stat(runtime.Paths); err != nil {
					t.Fatal(err)
				}
			} else {
				ctx := t.Context()
				if mode == "parent deadline" {
					deadline, cancel := context.WithTimeout(ctx, time.Second)
					t.Cleanup(cancel)
					ctx = deadline
				}
				if err := prepareAndClean(ctx, runtime); err == nil || !strings.Contains(err.Error(), "failed to clean") {
					t.Fatalf("prepare error = %v", err)
				}
			}
			retained, _, err := runtime.readState()
			if err != nil || !reflect.DeepEqual(retained, want) {
				t.Fatalf("pending work was lost: %+v: %v", retained, err)
			}
			raw, err := os.ReadFile(filepath.Join(artifact, "dump"))
			if err != nil || string(raw) != "partial" {
				t.Fatalf("writer data was removed: %q, %v", raw, err)
			}
			t.Setenv("NAS_TEST_BACKUP_MODE", "retry")
			for range 2 {
				if _, err := runtime.clean(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			backupPathsAbsent(t, artifact, runtime.State, runtime.Paths)
		})
	}
}

func TestBackupCleanupDistinguishesMissingProgramsAndAbsentSnapshots(t *testing.T) {
	for _, name := range []string{"missing executable", "permission denied", "snapshot absent", "snapshot still present"} {
		t.Run(name, func(t *testing.T) {
			runtime := backupFixture(t)
			directory := t.TempDir()
			switch name {
			case "missing executable":
				runtime.StorageTools = directory
			case "permission denied":
				runtime.StorageTools = directory
				if err := os.WriteFile(filepath.Join(directory, "zfs"), []byte("fixture"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "snapshot absent":
				runtime.StorageTools = writeStorageTools(t, "zfs", `if [ "$1" = list ]; then echo "dataset does not exist" >&2; fi; exit 1`)
			case "snapshot still present":
				runtime.StorageTools = writeStorageTools(t, "zfs", `test "$1" = list`)
			}
			tool, err := resolveStorageTool(runtime.StorageTools, "zfs")
			if err == nil {
				_, err = runBackupCommand(t.Context(), tool, "destroy", "tank/data@nas-v2-restic-1-1")
			}
			if name == "missing executable" && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("missing executable error = %v", err)
			}
			if name == "permission denied" && !errors.Is(err, os.ErrPermission) {
				t.Fatalf("permission error = %v", err)
			}
			resource := backupResourceFixture(runtime, "export")
			artifact := resource.NativeDump.ArtifactPath
			if err := os.MkdirAll(artifact, 0o700); err != nil {
				t.Fatal(err)
			}
			state := runtimeState{SchemaVersion: 1,
				Snapshots:   []backupSnapshot{{Dataset: "tank/data", Name: "nas-v2-restic-1-1"}},
				NativeDumps: []stagedNativeDump{{NativeDump: *resource.NativeDump, Source: resource.ID}}}
			if err := runtime.persist(state); err != nil {
				t.Fatal(err)
			}
			result, err := runtime.clean(t.Context())
			backupPathsAbsent(t, artifact)
			if name == "snapshot absent" {
				if err != nil || !slices.Equal(result["destroyed"], []string{"tank/data@nas-v2-restic-1-1"}) {
					t.Fatalf("absent snapshot was not checkpointed as done: %+v, %v", result, err)
				}
				backupPathsAbsent(t, runtime.State)
				return
			}
			if err == nil || !strings.Contains(err.Error(), "tank/data@nas-v2-restic-1-1") {
				t.Fatalf("unverified snapshot was treated as absent: %v", err)
			}
			if name != "snapshot still present" && !strings.Contains(err.Error(), "absence probe failed") {
				t.Fatalf("missing absence probe diagnostic: %v", err)
			}
			remaining, _, err := runtime.readState()
			if err != nil || !slices.Equal(remaining.Snapshots, state.Snapshots) || len(remaining.NativeDumps) != 0 {
				t.Fatalf("retained obligations = %+v: %v", remaining, err)
			}
		})
	}
}

func TestBackupPrepareFailureCheckpointsCompletedCleanup(t *testing.T) {
	for _, mode := range []string{"later resource fails", "cleanup interrupted"} {
		t.Run(mode, func(t *testing.T) {
			runtime := backupFixture(t)
			dump := backupResourceFixture(runtime, "export")
			a, b, c := "tank/a", "tank/b", "tank/c"
			idZFS := func(id string, name *string) backupResource {
				return backupResource{ID: id, Dataset: name, Path: "/" + *name, Consistency: "snapshot"}
			}
			setBackupInventory(t, runtime, dump, idZFS("a", &a), idZFS("b", &b), idZFS("c", &c))
			log := filepath.Join(filepath.Dir(runtime.State), "zfs.log")
			t.Setenv("NAS_TEST_BACKUP_LOG", log)
			t.Setenv("NAS_TEST_BACKUP_MODE", mode)
			t.Setenv("NAS_TEST_BACKUP_STATE", runtime.State)
			t.Setenv("NAS_TEST_ARTIFACT", dump.NativeDump.ArtifactPath)
			runtime.Systemctl = writeBackupTool(t, `
if [ "$1" = restart ]; then
  printf '%s' fresh > "$NAS_TEST_ARTIFACT/dump"
else
  test -f "$NAS_TEST_ARTIFACT/dump"
fi
`)
			runtime.StorageTools = writeStorageTools(t, "zfs", `
case "$1" in
get)
  if [ "$6" = tank/c ]; then
    echo "third resource unavailable" >&2
    exit 1
  else
    printf '/%s\n' "$6"
  fi
  ;;
snapshot)
  grep -q '"dataset": "'"${2%@*}"'"' "$NAS_TEST_BACKUP_STATE"
  printf '%s\n' "$*" >> "$NAS_TEST_BACKUP_LOG"
  ;;
destroy)
  printf '%s\n' "$*" >> "$NAS_TEST_BACKUP_LOG"
  if [ "${2%@*}" = tank/a ] && [ "$NAS_TEST_BACKUP_MODE" = "cleanup interrupted" ]; then
    echo "unable to destroy a" >&2
    exit 1
  fi
  ;;
list) test "$2" = -H || echo "$2" ;;
*) exit 9 ;;
esac
`)
			err := prepareAndClean(t.Context(), runtime)
			if err == nil || !strings.Contains(err.Error(), "third resource unavailable") {
				t.Fatalf("prepare reported %v", err)
			}
			backupPathsAbsent(t, dump.NativeDump.ArtifactPath)
			raw, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			operations := strings.Fields(string(raw))
			if len(operations) != 8 || operations[0] != "snapshot" || operations[2] != "snapshot" ||
				operations[4] != "destroy" || operations[6] != "destroy" ||
				operations[5] != operations[3] || operations[7] != operations[1] {
				t.Fatalf("unexpected snapshot lifecycle: %q", raw)
			}
			if mode == "later resource fails" {
				backupPathsAbsent(t, runtime.State)
				return
			}
			remaining, exists, err := runtime.readState()
			if err != nil || !exists || len(remaining.Snapshots) != 1 ||
				remaining.Snapshots[0].Dataset != "tank/a" || len(remaining.NativeDumps) != 0 {
				t.Fatalf("checkpoint after partial cleanup = %+v, %v", remaining, err)
			}
			t.Setenv("NAS_TEST_BACKUP_MODE", "retry")
			result, err := runtime.clean(t.Context())
			if err != nil || !slices.Equal(result["destroyed"], []string{operations[1]}) {
				t.Fatalf("retry revisited completed cleanup: %+v, %v", result, err)
			}
			backupPathsAbsent(t, runtime.State, runtime.Paths)
		})
	}
}

func TestBackupCleanupRetainsOnlyFailedDumpStops(t *testing.T) {
	runtime := backupFixture(t)
	a, b := backupResourceFixture(runtime, "a"), backupResourceFixture(runtime, "b")
	state := runtimeState{SchemaVersion: 1, Snapshots: []backupSnapshot{},
		NativeDumps: []stagedNativeDump{{NativeDump: *a.NativeDump, Source: a.ID}, {NativeDump: *b.NativeDump, Source: b.ID}}}
	for _, dump := range state.NativeDumps {
		if err := os.MkdirAll(dump.ArtifactPath, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := runtime.persist(state); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_TEST_BACKUP_MODE", "fail")
	runtime.Systemctl = writeBackupTool(t, `test "$2" = nas-v2-b.service || test "$NAS_TEST_BACKUP_MODE" = retry`)
	if _, err := runtime.clean(t.Context()); err == nil || !strings.Contains(err.Error(), a.NativeDump.ArtifactPath) {
		t.Fatalf("missing stop diagnostic: %v", err)
	}
	backupPathsAbsent(t, b.NativeDump.ArtifactPath)
	remaining, _, err := runtime.readState()
	if err != nil || !reflect.DeepEqual(remaining.NativeDumps, state.NativeDumps[:1]) {
		t.Fatalf("checkpoint after partial cleanup = %+v, %v", remaining, err)
	}
	if _, err := os.Stat(a.NativeDump.ArtifactPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_TEST_BACKUP_MODE", "retry")
	if _, err := runtime.clean(t.Context()); err != nil {
		t.Fatal(err)
	}
	backupPathsAbsent(t, a.NativeDump.ArtifactPath, runtime.State)
}

func TestBackupRuntimeValidatesInventoryBeforePublishingList(t *testing.T) {
	runtime := backupFixture(t)
	if err := os.WriteFile(runtime.Inventory, []byte(`{"schemaVersion":99,"resources":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.prepare(t.Context()); err == nil || !strings.Contains(err.Error(), "unsupported schema") {
		t.Fatalf("unexpected inventory diagnostic: %v", err)
	}
	backupPathsAbsent(t, runtime.State, runtime.Paths)
	setBackupInventory(t, runtime)
	result, err := runtime.prepare(t.Context())
	if err != nil || len(result.Paths) != 0 {
		t.Fatalf("empty inventory failed: %+v: %v", result, err)
	}
	for range 2 {
		out, err := runtime.clean(t.Context())
		if err != nil || len(out["destroyed"]) != 0 {
			t.Fatalf("empty cleanup failed: %+v: %v", out, err)
		}
	}
	backupPathsAbsent(t, runtime.State, runtime.Paths)
}

func TestBackupVerificationRejectsRestorePathEscape(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	verifier := restoreVerifier{resolved: root}
	if _, err := verifier.restoredPath("/escape", "restore fixture"); err == nil || !strings.Contains(err.Error(), "escapes verification root") {
		t.Fatalf("escape diagnostic = %v", err)
	}
}

// prepareAndClean is one backup run without Restic.
func prepareAndClean(ctx context.Context, runtime Runtime) error {
	result, err := runtime.prepare(ctx)
	if err != nil || len(result.Failures) == 0 {
		return err
	}
	_, err = runtime.clean(ctx)
	return errors.Join(errors.New(strings.Join(result.Failures, "; ")), err)
}

func TestBackupPrepareKeepsTheResourcesThatWork(t *testing.T) {
	runtime := backupFixture(t)
	files := t.TempDir()
	moved, good := "tank/moved", "tank/good"
	setBackupInventory(t, runtime,
		backupResource{ID: "files", Path: files, Consistency: "filesystem"},
		backupResource{ID: "moved", Dataset: &moved, Path: "/tank/moved", Consistency: "snapshot"},
		backupResource{ID: "good", Dataset: &good, Path: "/tank/good", Consistency: "snapshot"})
	runtime.StorageTools = writeStorageTools(t, "zfs", `
if [ "$1" = get ]; then
  if [ "$6" = tank/moved ]; then echo /elsewhere; else printf '/%s\n' "$6"; fi
fi
`)
	result, err := runtime.prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Failures) != 1 || !strings.Contains(result.Failures[0], `"moved"`) {
		t.Fatalf("failures = %q", result.Failures)
	}
	listed, err := readPrepared(runtime.Paths)
	if err != nil || len(listed) != 2 || !slices.Contains(listed, preparedPath{Source: files, Target: files}) ||
		!slices.ContainsFunc(listed, func(entry preparedPath) bool {
			return entry.Target == "/tank/good" && strings.HasPrefix(entry.Source, "/tank/good/.zfs/snapshot/")
		}) {
		t.Fatalf("list = %+v: %v", listed, err)
	}
}

func TestBackupPrepareWithoutAnInventoryReportsIt(t *testing.T) {
	runtime := backupFixture(t)
	runtime.Inventory = filepath.Join(t.TempDir(), "missing.json")
	result, err := runtime.prepare(t.Context())
	if err != nil || len(result.Failures) != 1 || len(result.Paths) != 0 {
		t.Fatalf("result = %+v: %v", result, err)
	}
	if _, err := os.Stat(runtime.Paths); err != nil {
		t.Fatal(err)
	}
}

func TestBackupPrepareSweepsOnlySnapshotsOfLostRuns(t *testing.T) {
	runtime := backupFixture(t)
	data, other := "tank/data", "tank/other"
	setBackupInventory(t, runtime,
		backupResource{ID: "data", Dataset: &data, Path: "/tank/data", Consistency: "snapshot"},
		backupResource{ID: "same", Dataset: &data, Path: "/tank/data", Consistency: "snapshot"},
		backupResource{ID: "live", Dataset: &other, Path: "/tank/other", Consistency: "filesystem"})
	if err := runtime.persist(runtimeState{SchemaVersion: 1, NativeDumps: []stagedNativeDump{},
		Snapshots: []backupSnapshot{{Dataset: data, Name: "nas-v2-restic-7-7"}}}); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("NAS_TEST_BACKUP_LOG", log)
	runtime.StorageTools = writeStorageTools(t, "zfs", `
case "$1" in
get) printf '/%s\n' "$6" ;;
list)
  if [ "$2" != -H ]; then exit 0; fi
  test "$8" = 1
  for name in nas-v2-restic-1-1 nas-v2-restic-2-2 nas-v2-restic-7-7 nas-v2-restic-keep nas-v2-restic-3-3x autosnap_1; do
    printf '%s@%s\n' "$9" "$name"
  done
  printf '%s/child@nas-v2-restic-4-4\n' "$9"
  ;;
destroy)
  printf '%s\n' "$*" >> "$NAS_TEST_BACKUP_LOG"
  if [ "$2" = tank/data@nas-v2-restic-2-2 ]; then echo "snapshot has dependent clones" >&2; exit 1; fi
  ;;
esac
`)
	result, err := runtime.prepare(t.Context())
	if err != nil || len(result.Paths) != 2 {
		t.Fatalf("result = %+v: %v", result, err)
	}
	if len(result.Failures) != 1 || !strings.Contains(result.Failures[0], "dependent clones") {
		t.Fatalf("failures = %q", result.Failures)
	}
	raw, err := os.ReadFile(log)
	if err != nil || string(raw) != "destroy tank/data@nas-v2-restic-1-1\ndestroy tank/data@nas-v2-restic-2-2\n" {
		t.Fatalf("destroyed = %q: %v", raw, err)
	}
}

func v2TestExecutable(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestASnapshotReportsTheFileSystemsBelowIt(t *testing.T) {
	mounts := []backupstatus.Mount{{Point: "/tank"}, {Point: "/tank/immich"}, {Point: "/tank/immich/.zfs/snapshot/daily"},
		{Point: "/tank/immich/.snapshots/autosnap_2026-06-15_12:00:00_hourly"},
		{Point: "/tank/immich/upload"}, {Point: "/tank/immich/db"}, {Point: "/tank/immich2"},
		{Point: "/tank/immich/thumbs"}, {Point: "/tank/immich/thumbs/large"}, {Point: "/tank/immich/db/wal"},
		{Point: "/tank/immich/db.copy-import"}}
	missed := missedMounts("/tank/immich", backupInventory{
		Resources: []backupResource{{Path: "/tank/immich"}, {Path: "/tank/immich/db.copy-20261226T010203Z"}},
		Excluded:  []string{"/tank/immich/thumbs"},
	}, mounts)
	if !slices.Equal(missed, []string{"/tank/immich/upload", "/tank/immich/db.copy-import"}) {
		t.Fatalf("missed = %q", missed)
	}
}

func TestBtrfsSnapshotBackupPrepareAndClean(t *testing.T) {
	root := t.TempDir()
	mnt := filepath.Join(root, "tank")
	if err := os.MkdirAll(filepath.Join(mnt, ".snapshots"), 0o755); err != nil {
		t.Fatal(err)
	}
	toolsDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(root, "btrfs.log")
	t.Setenv("NAS_STORAGE_BACKEND", "btrfs")
	t.Setenv("NAS_TEST_BTRFS_MNT", mnt)
	t.Setenv("NAS_TEST_BTRFS_LOG", logFile)

	findmntScript := "#!/bin/sh\nprintf '%s /dev/vdb[/nas] rw,subvolid=256,subvol=/nas\\n' \"$NAS_TEST_BTRFS_MNT\"\n"
	btrfsScript := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$NAS_TEST_BTRFS_LOG"
case "$1 $2" in
  "filesystem show")
    printf "Label: 'tank'  uuid: aaaa\n\tTotal devices 1 FS bytes used 100\n\tdevid    1 size 1000 used 100 path /dev/vdb\n"
    ;;
  "subvolume list")
    printf 'ID 256 gen 10 top level 5 path nas\nID 257 gen 10 top level 256 path .snapshots\n%s' "${NAS_TEST_BTRFS_CHILD-}"
    ;;
  "subvolume snapshot")
    mkdir -p "$5"
    ;;
  "subvolume delete")
    rm -rf "$3"
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(toolsDir, "findmnt"), []byte(findmntScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolsDir, "btrfs"), []byte(btrfsScript), 0o700); err != nil {
		t.Fatal(err)
	}
	dataset := "tank/nas"
	inventory := backupInventory{SchemaVersion: 1, Resources: []backupResource{
		{ID: "app-data", Path: mnt, Dataset: &dataset, Consistency: "snapshot"},
	}}
	raw, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	selected := filepath.Join(root, "selected.json")
	if err := os.WriteFile(selected, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	runtime := Runtime{
		Inventory: filepath.Join(root, "inventory.json"), State: filepath.Join(root, "state.json"),
		Paths: filepath.Join(root, "paths"), Staging: filepath.Join(root, "staging"),
		StorageTools: toolsDir,
	}
	if err := os.Symlink(selected, runtime.Inventory); err != nil {
		t.Fatal(err)
	}
	res, err := runtime.prepare(t.Context())
	if err != nil {
		t.Fatalf("btrfs prepare: %v", err)
	}
	if len(res.Paths) != 1 || !strings.HasPrefix(res.Paths[0].Source, filepath.Join(mnt, ".snapshots", "nas-v2-restic-")) {
		t.Fatalf("unexpected btrfs prepared paths: %+v", res.Paths)
	}
	if _, err := runtime.clean(t.Context()); err != nil {
		t.Fatalf("btrfs clean: %v", err)
	}
	logged, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "subvolume snapshot -r ") || !strings.Contains(string(logged), "subvolume delete ") {
		t.Fatalf("unexpected btrfs commands:\n%s", logged)
	}

	// The snapshot has an empty directory in the place of a subvolume.
	t.Setenv("NAS_TEST_BTRFS_CHILD", "ID 258 gen 11 top level 256 path apps/photos\n")
	res, err = runtime.prepare(t.Context())
	if err != nil {
		t.Fatalf("btrfs prepare with a subvolume: %v", err)
	}
	if len(res.Failures) != 1 || !strings.Contains(res.Failures[0], filepath.Join(mnt, "apps/photos")+" is not in its snapshot") {
		t.Fatalf("failures = %q", res.Failures)
	}
}

func TestResolveStorageToolPinsMultipleDirectoriesAndRefusesTraversal(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	tool := filepath.Join(second, "btrfs")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := resolveStorageTool(first+string(os.PathListSeparator)+second, "btrfs")
	if err != nil || got != tool {
		t.Fatalf("got %q, %v; want %q", got, err, tool)
	}
	for name, call := range map[string][2]string{
		"empty path":   {"", "zfs"},
		"relative dir": {"relative/bin", "zfs"},
		"traversal":    {second, "../btrfs"},
		"path in name": {second, "sub/btrfs"},
		"missing tool": {first, "btrfs"},
	} {
		if _, err := resolveStorageTool(call[0], call[1]); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
