package nasstate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/restorerule"
)

func TestRollbackSnapshotIsCapturedBeforeQuiesce(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("original-public\n", "original-sensitive\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(public, []byte("mutated-public\n"), 0o640))
	var order []string
	var quiesceArgs []*bool
	realExport := f.m.exportBundle
	f.m.fn.exportBundle = func(output string, sensitive bool, quiesce *bool) (*Manifest, error) {
		order = append(order, "export")
		quiesceArgs = append(quiesceArgs, quiesce)
		return realExport(output, sensitive, quiesce)
	}
	realStop := f.m.stopActiveUnits
	f.m.fn.stopUnits = func(s UnitSnapshot) error { order = append(order, "stop"); return realStop(s) }
	_, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustNotFail(t, err)
	if !reflect.DeepEqual(order, []string{"export", "stop"}) || len(quiesceArgs) != 1 || quiesceArgs[0] == nil || *quiesceArgs[0] {
		t.Fatalf("order=%v quiesce=%v", order, quiesceArgs)
	}
}

// rejectFirstVerification fails the restored state but accepts the rollback.
func (f *fixture) rejectFirstVerification() {
	verify, rejected := f.m.fn.verifyRestored, false
	f.m.fn.verifyRestored = func(staging *Staging, manifest *Manifest) error {
		if !rejected {
			rejected = true
			return errors.New("digest mismatch")
		}
		return verify(staging, manifest)
	}
}

func TestQuiesceHappensBeforeBothForwardAndRollbackApply(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("bundle-public\n", "bundle-sensitive\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(public, []byte("mutated-public\n"), 0o640))
	var events []string
	realApply, realStop := f.m.applyExtracted, f.m.stopActiveUnits
	f.m.fn.stopUnits = func(s UnitSnapshot) error { events = append(events, "stop-writers"); return realStop(s) }
	f.m.fn.applyExtracted = func(staging *Staging, manifest *Manifest, absence bool) error {
		events = append(events, map[bool]string{true: "rollback-apply", false: "forward-apply"}[absence])
		return realApply(staging, manifest, absence)
	}
	f.rejectFirstVerification()
	f.m.fn.reapplyConsumers = func(UnitSnapshot) error { events = append(events, "restart-writers"); return nil }
	_, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustFail(t, err, "digest mismatch")
	want := []string{"stop-writers", "forward-apply", "stop-writers", "rollback-apply", "restart-writers"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
	if f.read(public) != "mutated-public\n" {
		t.Fatalf("public = %q", f.read(public))
	}
}

func TestAnUnwritableJournalDoesNotPreventTheRollback(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("bundle-public\n", "bundle-sensitive\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(public, []byte("mutated-public\n"), 0o640))
	f.rejectFirstVerification()
	f.m.fn.reapplyConsumers = func(UnitSnapshot) error { return nil }
	update := f.m.fn.journalUpdate
	f.m.fn.journalUpdate = func(status string, apply func(*journalRecord)) error {
		if status == "rolling-back" || status == "failed-rolled-back" {
			return errors.New("no space left on device")
		}
		return update(status, apply)
	}
	_, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustFail(t, err, "digest mismatch")
	mustFail(t, err, "no space left on device")
	if f.read(public) != "mutated-public\n" {
		t.Fatalf("the restored state stayed live: %q", f.read(public))
	}
}

func TestAnUnsyncedLastJournalEntryDoesNotUndoTheRestore(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("bundle-public\n", "bundle-sensitive\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(public, []byte("mutated-public\n"), 0o640))
	f.m.fn.reapplyConsumers = func(UnitSnapshot) error { return nil }
	update := f.m.fn.journalUpdate
	f.m.fn.journalUpdate = func(status string, apply func(*journalRecord)) error {
		if err := update(status, apply); err != nil || status != restorerule.PhaseCommitted {
			return err
		}
		return outcome.Committed(f.m.cfg.RestoreJournal, errors.New("directory sync failed"))
	}
	result, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustNotFail(t, err)
	if !result.OK || result.Outcome.CleanupComplete || len(result.Warnings) != 1 || f.read(public) != "bundle-public\n" {
		t.Fatalf("%+v, public = %q", result, f.read(public))
	}
}

func TestVerifyRestoredStateDetectsContentAndKindMismatch(t *testing.T) {
	f := newFixture(t, "")
	live := f.write("live", "restored", 0o640)
	registry := registryJSON(t, pathSpec("live", live, false, false, "0640"))
	f.m.cfg.RegistryJSON = &registry
	directory := f.path("staging")
	staging := &Staging{dir: directory}
	staging.manifest = nil
	mustNotFail(t, os.MkdirAll(filepath.Join(directory, "payload"), 0o755))
	manifest := &Manifest{Entries: []Entry{{Name: an("live"), Status: StatusCaptured, Payload: memberOf("payload/live")}}}
	mustNotFail(t, os.WriteFile(filepath.Join(directory, "payload", "live"), []byte("restored"), 0o600))
	mustNotFail(t, f.m.verifyRestoredState(staging, manifest))
	mustNotFail(t, os.WriteFile(filepath.Join(directory, "payload", "live"), []byte("other"), 0o600))
	mustFail(t, f.m.verifyRestoredState(staging, manifest), "digest mismatch")
	mustNotFail(t, os.Remove(filepath.Join(directory, "payload", "live")))
	mustNotFail(t, os.Mkdir(filepath.Join(directory, "payload", "live"), 0o755))
	mustFail(t, f.m.verifyRestoredState(staging, manifest), "kind mismatch")
	mustNotFail(t, os.Remove(live))
	mustFail(t, f.m.verifyRestoredState(staging, manifest), "restored path is missing")
}

func TestIncompleteCleanupIsReportedWithoutARollback(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("bundle-public\n", "bundle-sensitive\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(public, []byte("mutated-public\n"), 0o640))
	f.m.fn.applyExtracted = func(staging *Staging, manifest *Manifest, absence bool) error {
		mustNotFail(t, f.m.applyExtracted(staging, manifest, absence))
		return outcome.Committed("the state", errors.New("old content remains"))
	}
	result, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustNotFail(t, err)
	want := outcome.Result{Committed: true, Rollback: outcome.None}
	if result.Outcome != want || len(result.Warnings) != 1 || f.read(public) != "bundle-public\n" {
		t.Fatalf("result = %+v, public = %q", result, f.read(public))
	}
	if record := f.journal(); record["status"] != "committed" ||
		!reflect.DeepEqual(record["outcome"], map[string]any{"committed": true, "rollback": "none", "cleanupComplete": false, "recoveryRequired": false}) {
		t.Fatalf("journal = %v", record)
	}

	// A real failure still rolls back, and the journal says that it did.
	mustNotFail(t, os.WriteFile(public, []byte("mutated-public\n"), 0o640))
	f.rejectFirstVerification()
	_, err = f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustFail(t, err, "digest mismatch")
	if record := f.journal(); f.read(public) != "mutated-public\n" || !reflect.DeepEqual(record["outcome"],
		map[string]any{"committed": false, "rollback": "confirmed", "cleanupComplete": false, "recoveryRequired": false}) {
		t.Fatalf("journal = %v, public = %q", record, f.read(public))
	}
}

func TestExportSaysThatTheBundleIsInPlaceWhenOnlyTheSyncFailed(t *testing.T) {
	f := newFixture(t, "")
	f.standard("public\n", "sensitive\n")
	bundle := f.path("state.tar.gz")
	f.m.fn.syncDirectory = func(string) error { return errors.New("sync failed") }
	if _, err := f.m.exportBundle(bundle, true, nil); !outcome.IsCommitted(err) {
		t.Fatalf("export error = %v", err)
	}
	if _, err := f.m.validateBundle(bundle); err != nil {
		t.Fatal(err)
	}
}
