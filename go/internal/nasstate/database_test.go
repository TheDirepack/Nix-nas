package nasstate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDatabaseCommandBoundaries(t *testing.T) {
	got, err := databaseCommand(nil, "UNSET", []string{"tool", "{file}"}, "{file}", "/tmp/value")
	mustNotFail(t, err)
	if !reflect.DeepEqual(got, []string{"tool", "/tmp/value"}) {
		t.Fatalf("command = %v", got)
	}
	for raw, fragment := range map[string]string{
		"not-json": "must be a JSON command array", "[]": "nonempty JSON command array", `{"a":1}`: "must be a JSON command array",
		`[1]`: "must be a JSON command array", `[""]`: "nonempty JSON command array", `["a",""]`: "nonempty JSON command array",
	} {
		_, err := databaseCommand(&raw, "TEST_COMMAND", []string{"x"}, "{x}", "value")
		mustFail(t, err, fragment, "TEST_COMMAND")
	}
	custom := `["a","{x}","b"]`
	got, err = databaseCommand(&custom, "TEST_COMMAND", []string{"x"}, "{x}", "value")
	mustNotFail(t, err)
	if !reflect.DeepEqual(got, []string{"a", "value", "b"}) {
		t.Fatalf("command = %v", got)
	}
}

func TestRunToPrivateFileBoundsTimeoutsAndKillsDescendants(t *testing.T) {
	f := newFixture(t, "")
	mustNotFail(t, os.MkdirAll(f.cfg.RuntimeRoot, 0o700))
	target := filepath.Join(f.cfg.RuntimeRoot, "out")
	code, err := f.m.runToPrivateFile([]string{"sh", "-c", "printf stdout-data; exit 3"}, target, 5*time.Second)
	mustNotFail(t, err)
	if code != 3 {
		t.Fatalf("code = %d", code)
	}
	if _, statErr := os.Stat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("output of a failed command was kept")
	}

	started := time.Now()
	_, err = f.m.runToPrivateFile([]string{"sleep", "5"}, target, 50*time.Millisecond)
	mustFail(t, err, "Command timed out")
	if time.Since(started) > 4*time.Second {
		t.Fatal("timeout was not enforced")
	}

	marker := filepath.Join(f.root, "descendant-survived")
	_, err = f.m.runToPrivateFile([]string{"sh", "-c", "(sleep 0.3; echo bad > '" + marker + "') & sleep 5"}, target, 50*time.Millisecond)
	mustFail(t, err, "Command timed out")
	time.Sleep(600 * time.Millisecond)
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("timed-out subprocess descendant escaped its process group")
	}

	if _, err := f.m.runToPrivateFile([]string{"definitely-not-installed"}, target, time.Second); err == nil {
		t.Fatal("missing command was accepted")
	}
	mustNotFail(t, os.WriteFile(target, nil, 0o600))
	_, err = f.m.runToPrivateFile([]string{"true"}, target, time.Second)
	mustFail(t, err, "Unable to create private command output")
}

func TestDatabaseDumpStreamsIntoRootOpenedPrivateTarget(t *testing.T) {
	f := newFixture(t, "")
	private := f.path("private")
	mustNotFail(t, os.Mkdir(private, 0o700))
	target := filepath.Join(private, "authentik.pgdump")
	command, err := json.Marshal([]string{"sh", "-c", `test "$1" = /dev/stdout && printf PGDMPfixture`, "sh", "{output}"})
	mustNotFail(t, err)
	raw := string(command)
	f.m.cfg.PGDumpCommand = &raw
	mustNotFail(t, f.m.dumpDatabase(target))
	if f.read(target) != "PGDMPfixture" {
		t.Fatalf("dump = %q", f.read(target))
	}
	if info, _ := os.Stat(target); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	failing := `["sh","-c","exit 1"]`
	f.m.cfg.PGDumpCommand = &failing
	mustFail(t, f.m.dumpDatabase(filepath.Join(private, "second")), "database export failed")
}

func TestDatabaseRestoreStreamsPayloadOnStdin(t *testing.T) {
	f := newFixture(t, "")
	payload := f.write("payload.dump", "PGDMP-bytes", 0o600)
	received := f.path("received")
	command, _ := json.Marshal([]string{"sh", "-c", `cat > "$1"`, "sh", received})
	raw := string(command)
	f.m.cfg.PGRestoreCommand = &raw
	mustNotFail(t, f.m.restoreDatabase(payload))
	if f.read(received) != "PGDMP-bytes" {
		t.Fatalf("received = %q", f.read(received))
	}
	failing := `["sh","-c","cat >/dev/null; echo secret-detail >&2; exit 2"]`
	f.m.cfg.PGRestoreCommand = &failing
	err := f.m.restoreDatabase(payload)
	mustFail(t, err, "database restore failed; rollback is required")
	if strings.Contains(err.Error(), "secret-detail") {
		t.Fatal("command output leaked into the error")
	}
}

func TestDatabaseComparisonDigestNormalizesVolatileDumpHeaders(t *testing.T) {
	f := newFixture(t, "")
	digest := func(script string) string {
		command, _ := json.Marshal([]string{"sh", "-c", script})
		raw := string(command)
		f.m.cfg.PGCompareCommand = &raw
		value, err := f.m.databaseComparisonDigest()
		mustNotFail(t, err)
		return value
	}
	one := digest("printf -- '-- Dumped from database version 16\\nINSERT 1;   \\n-- Started on 2026-01-01\\n'")
	two := digest("printf -- '-- Dumped from database version 17\\nINSERT 1;\\n-- Started on 2027-02-02\\n'")
	other := digest("printf 'INSERT 2;\\n'")
	if one != two || one == other {
		t.Fatalf("digests: %s %s %s", one, two, other)
	}
	failing := `["sh","-c","exit 1"]`
	f.m.cfg.PGCompareCommand = &failing
	_, err := f.m.databaseComparisonDigest()
	mustFail(t, err, "comparison export failed")
	f.noStagingLeft()
}

func (f *fixture) databaseRegistry(public, sensitive, optional string) {
	registry := registryJSON(f.t,
		pathSpec("public", public, false, false, "0640"),
		pathSpec("sensitive", sensitive, true, false, "0600"),
		pathSpec("optional", optional, false, true, "0750"),
		databaseSpec(),
	)
	f.m.cfg.RegistryJSON = &registry
}

func TestDatabaseVerificationFailureRequiescesWritersBeforeRollback(t *testing.T) {
	f := newFixture(t, "")
	public := f.write("public.txt", "bundle-public\n", 0o640)
	sensitive := f.write("sensitive.txt", "bundle-sensitive\n", 0o600)
	f.databaseRegistry(public, sensitive, f.path("missing"))
	digests := []string{strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("b", 64)}
	f.m.fn.databaseDigest = func() (string, error) {
		if len(digests) == 0 {
			return strings.Repeat("c", 64), nil
		}
		next := digests[0]
		digests = digests[1:]
		return next, nil
	}
	f.m.fn.dumpDatabase = func(target string) error {
		mustNotFail(t, os.MkdirAll(filepath.Dir(target), 0o700))
		return os.WriteFile(target, []byte("-- dump\n"), 0o600)
	}
	f.active["postgresql.service"], f.active["firewalld.service"] = true, true
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(public, []byte("pre-restore-public\n"), 0o640))
	mustNotFail(t, os.WriteFile(sensitive, []byte("pre-restore-sensitive\n"), 0o600))

	var events []string
	realApply, realReapply := f.m.applyExtracted, f.m.reapplyRuntimeConsumers
	f.m.fn.applyExtracted = func(staging *Staging, manifest *Manifest, absence bool) error {
		events = append(events, map[bool]string{true: "rollback-apply", false: "forward-apply"}[absence])
		return realApply(staging, manifest, absence)
	}
	f.m.fn.restoreDatabase = func(string) error { events = append(events, "restore-database"); return nil }
	f.m.fn.reapplyConsumers = func(s UnitSnapshot) error {
		events = append(events, "reapply-runtime-consumers")
		return realReapply(s)
	}
	f.m.fn.stopUnits = func(UnitSnapshot) error { events = append(events, "stop-writers"); return nil }

	_, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustFail(t, err, "Post-restore validation failed for authentik-database")
	want := []string{"stop-writers", "forward-apply", "restore-database", "stop-writers", "rollback-apply", "restore-database", "reapply-runtime-consumers"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("events = %v\nwant     %v", events, want)
	}
	if f.read(public) != "pre-restore-public\n" || f.read(sensitive) != "pre-restore-sensitive\n" {
		t.Fatal("rollback did not restore the pre-restore files")
	}
	journal := f.journal()
	snapshot, _ := journal["unitSnapshot"].(map[string]any)
	if journal["status"] != "failed-rolled-back" || snapshot["firewalld.service"] != nil || snapshot["nas-protected-services.target"] == nil {
		t.Fatalf("journal = %v", journal)
	}
}

func TestDatabaseRestoreStartsPostgreSQLBeforeApplyingAndExportRecordsDigest(t *testing.T) {
	f := newFixture(t, "")
	public := f.write("public.txt", "p", 0o640)
	sensitive := f.write("sensitive.txt", "s", 0o600)
	f.databaseRegistry(public, sensitive, f.path("missing"))
	digest := strings.Repeat("d", 64)
	f.m.fn.databaseDigest = func() (string, error) { return digest, nil }
	f.m.fn.dumpDatabase = func(target string) error { return os.WriteFile(target, []byte("dump"), 0o600) }
	bundle := f.path("state.tar.gz")
	manifest := f.export(bundle, true)
	last := manifest.Entries[len(manifest.Entries)-1]
	if last.Kind != KindDatabase || last.ComparisonDigest == nil || last.ComparisonDigest.String() != digest || last.Status != StatusCaptured {
		t.Fatalf("entry = %+v", last)
	}
	result, err := f.m.compareBundle(bundle)
	mustNotFail(t, err)
	if result.Drift {
		t.Fatalf("diff = %v", result.Report)
	}
	digest = strings.Repeat("e", 64)
	result, err = f.m.compareBundle(bundle)
	mustNotFail(t, err)
	if !result.Drift || rowStatus(result, "authentik-database") != "drift" {
		t.Fatalf("diff = %v", result.Report)
	}
	var restored []string
	f.m.fn.restoreDatabase = func(source string) error { restored = append(restored, source); return nil }
	f.m.fn.databaseDigest = func() (string, error) { return strings.Repeat("d", 64), nil }
	mustNotFail(t, os.WriteFile(public, []byte("changed"), 0o640))
	_, err = f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustNotFail(t, err)
	calls := f.systemctlCalls()
	if len(restored) != 1 || !contains(calls, "start postgresql.service") {
		t.Fatalf("restored=%v calls=%v", restored, calls)
	}
}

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
	f.m.fn.verifyRestored = func(*Staging, *Manifest) error { return errors.New("digest mismatch") }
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
	f.m.fn.verifyRestored = func(*Staging, *Manifest) error { return errors.New("digest mismatch") }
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
