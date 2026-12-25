package appbackup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoverySetDescribesAndChecksTheBackup(t *testing.T) {
	runtime := backupFixture(t)
	root := filepath.Dir(runtime.State)
	dataset := "tank/data"
	setBackupInventory(t, runtime,
		backupResource{ID: "data", Dataset: &dataset, Path: "/tank/data", Consistency: "zfs-snapshot"},
		backupResourceFixture(runtime, "export"))
	if err := runtime.persist(runtimeState{SchemaVersion: 1, NativeDumps: []stagedNativeDump{},
		Snapshots: []backupSnapshot{{Dataset: dataset, Name: "nas-v2-restic-1-1"}}}); err != nil {
		t.Fatal(err)
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	state, database, dump := filepath.Join(root, "state.tar.gz"), filepath.Join(root, "NAS.kdbx"), filepath.Join(root, "database")
	write(state, "bundle")
	write(database, "keys")
	write(filepath.Join(dump, "db"), "dump")
	plan := filepath.Join(root, "plan.json")
	write(plan, `{"desiredRevision":"abc","schemaVersion":1}`)
	output := filepath.Join(root, "set.json")
	create := func() error {
		set := NewRecoverySet()
		set.Host, set.System.Version = recoverySetHost{Name: "nas", ID: "0a0b0c0d"}, "1.0.0"
		for _, part := range []struct {
			value string
			live  bool
		}{{"control-state=" + state, false}, {"database=" + dump, false}, {"keepass=" + database, true}} {
			if err := set.AddPart(part.value, part.live); err != nil {
				t.Fatal(err)
			}
		}
		return set.Write(t.Context(), output, RecoverySources{System: root, Plan: plan, Inventory: runtime.Inventory, State: runtime.State})
	}

	contents, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Remove(plan), create()); err != nil {
		t.Fatalf("a set before the first apply: %v", err)
	}
	if err := errors.Join(os.Mkdir(plan, 0o700), create()); err == nil || !strings.Contains(err.Error(), "plan.json") {
		t.Fatalf("a plan that cannot be read is not reported: %v", err)
	}
	if err := os.Remove(plan); err != nil {
		t.Fatal(err)
	}
	write(plan, string(contents))

	if err := create(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var set RecoverySet
	if err := json.Unmarshal(raw, &set); err != nil {
		t.Fatal(err)
	}
	if set.System.DesiredRevision != "abc" || set.System.Generation == "" || len(set.Parts) != 3 || len(set.NotIncluded) == 0 ||
		len(set.Applications) != 2 || set.Applications[0].Path != "tank/data@nas-v2-restic-1-1" {
		t.Fatalf("set = %s", raw)
	}

	// The isolated restore puts every path below its own root.
	restored := t.TempDir()
	if err := os.CopyFS(filepath.Join(restored, root), os.DirFS(root)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{state, database, filepath.Join(dump, "db")} {
		if err := os.Chmod(filepath.Join(restored, path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(restored, dump), 0o700); err != nil { // #nosec G302 -- the mode of the original
		t.Fatal(err)
	}
	verify := func() ([]string, error) {
		return restoreVerifier{resolved: restored}.verifyRecoverySet(output)
	}
	if notes, err := verify(); err != nil || len(notes) != 0 {
		t.Fatalf("untouched restore: %q, %v", notes, err)
	}
	write(filepath.Join(restored, database), "changed keys")
	if notes, err := verify(); err != nil || len(notes) != 1 || !strings.Contains(notes[0], "keepass") {
		t.Fatalf("live part: %q, %v", notes, err)
	}
	write(filepath.Join(restored, state), "damaged")
	if _, err := verify(); err == nil || !strings.Contains(err.Error(), "control-state differs") {
		t.Fatalf("damaged part: %v", err)
	}
	if err := os.Remove(filepath.Join(restored, state)); err != nil {
		t.Fatal(err)
	}
	if _, err := verify(); err == nil || !strings.Contains(err.Error(), "control-state cannot be read") {
		t.Fatalf("missing part: %v", err)
	}

	// A part that could not be made is recorded, reported and never verified.
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := create(); err == nil || !strings.Contains(err.Error(), "control-state cannot be read") {
		t.Fatal(err)
	}
	if _, err := verify(); err == nil || !strings.Contains(err.Error(), "control-state is missing from the recovery set") {
		t.Fatalf("incomplete set: %v", err)
	}
}
