package nasstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"golang.org/x/sys/unix"
)

var unresolvedPhases = []string{
	"manual-recovery-required", "quiescing", "quiesced",
	"state-applied", "rolling-back", "unknown-future-phase",
}

func (f *fixture) seedRecovery(status string) (string, []byte) {
	f.t.Helper()
	mustNotFail(f.t, f.m.secureRollbackRoot())
	rollback := filepath.Join(f.cfg.RollbackRoot, "rollback-needed.tar.gz")
	mustNotFail(f.t, os.WriteFile(rollback, []byte("recovery evidence"), 0o600))
	mustNotFail(f.t, os.Chtimes(rollback, time.Unix(1, 0), time.Unix(1, 0)))
	record := map[string]any{
		"schemaVersion": 1, "workflow": "state-restore", "status": status, "updatedAt": 5, "restoreId": "aaaaaaaaaaaaaaaaaaaaaaaa",
		"rollbackBundle": rollback, "unitSnapshot": map[string]any{"app.service": true}, "primaryError": "original failure",
	}
	mustNotFail(f.t, opjournal.AtomicWriteJSON(f.cfg.RestoreJournal, record, 0o600))
	return rollback, []byte(f.read(f.cfg.RestoreJournal))
}

func (f *fixture) simpleBundle() (public, bundle string) {
	public = f.write("public", "saved", 0o644)
	bundle = f.path("bundle.tar.gz")
	f.export(bundle, false)
	return public, bundle
}

func pathRegistry(f *fixture, count int) string {
	specs := []authoritySpec{
		pathSpec("public", f.path("public"), false, false, "0640"),
		pathSpec("sensitive", f.path("secret"), true, false, "0600"),
		pathSpec("optional", f.path("missing"), false, true, "0750"),
	}
	return registryJSON(f.t, specs[:count]...)
}

func TestRejectedRestorePreservesUnresolvedEvidence(t *testing.T) {
	f := newFixture(t, "")
	registry := pathRegistry(f, 3)
	f.m.cfg.RegistryJSON = &registry
	_, bundle := f.simpleBundle()
	for _, phase := range unresolvedPhases {
		for name, candidate := range map[string]struct{ bundle, host string }{
			"valid":        {bundle, f.hostname()},
			"wrong-host":   {bundle, "wrong-host"},
			"missing-file": {f.path("missing.tar.gz"), f.hostname()},
		} {
			t.Run(phase+"/"+name, func(t *testing.T) {
				rollback, evidence := f.seedRecovery(phase)
				_, err := f.m.restoreBundle(candidate.bundle, RestoreOptions{ConfirmHost: candidate.host})
				mustFail(t, err, "Unresolved state restore")
				if !bytes.Equal([]byte(f.read(f.cfg.RestoreJournal)), evidence) {
					t.Fatal("journal evidence changed")
				}
				if _, err := os.Stat(rollback); err != nil {
					t.Fatal("rollback bundle was removed")
				}
			})
		}
	}
}

func TestPruningPinsUnresolvedRecoveryBeyondAgeAndCount(t *testing.T) {
	f := newFixture(t, "")
	for _, phase := range unresolvedPhases {
		t.Run(phase, func(t *testing.T) {
			rollback, evidence := f.seedRecovery(phase)
			expendable := filepath.Join(f.cfg.RollbackRoot, "rollback-expendable.tar.gz")
			mustNotFail(t, os.WriteFile(expendable, []byte("old"), 0o600))
			f.m.cfg.RollbackRetainCount = 0
			mustNotFail(t, f.m.pruneRollbacks(""))
			if _, err := os.Stat(rollback); err != nil {
				t.Fatal("pinned rollback was pruned")
			}
			if _, err := os.Stat(expendable); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unpinned rollback survived")
			}
			if f.read(f.cfg.RestoreJournal) != string(evidence) {
				t.Fatal("journal changed")
			}
		})
	}
}

func TestCorruptOrUnrecognizedJournalBlocksRestoreAndPruning(t *testing.T) {
	f := newFixture(t, "")
	unknownField := `{"schemaVersion":1,"workflow":"state-restore","status":"committed","surprise":true}`
	for _, value := range []string{"{broken", "[]", `{"schemaVersion":2}`, `{"status":"unknown"}`, unknownField} {
		t.Run(value, func(t *testing.T) {
			rollback, _ := f.seedRecovery("manual-recovery-required")
			mustNotFail(t, os.WriteFile(f.cfg.RestoreJournal, []byte(value), 0o600))
			f.m.cfg.RollbackRetainCount = 0
			if err := f.m.pruneRollbacks(""); !isStateError(err) {
				t.Fatalf("prune error = %v", err)
			}
			if _, err := f.restore("missing", RestoreOptions{}); !isStateError(err) {
				t.Fatalf("restore error = %v", err)
			}
			if _, err := os.Stat(rollback); err != nil {
				t.Fatal("rollback bundle was removed")
			}
			if f.read(f.cfg.RestoreJournal) != value {
				t.Fatal("journal changed")
			}
		})
	}
}

func TestAcknowledgementArchivesEvidenceAndAllowsNewRestore(t *testing.T) {
	f := newFixture(t, "")
	rollback, evidence := f.seedRecovery("manual-recovery-required")
	const restoreID = "aaaaaaaaaaaaaaaaaaaaaaaa"
	for _, attempt := range []struct{ id, host string }{{"wrong", f.hostname()}, {restoreID, "wrong"}} {
		if _, err := f.m.acknowledgeRestoreRecovery(attempt.id, attempt.host); !isStateError(err) {
			t.Fatalf("acknowledgement %v = %v", attempt, err)
		}
		if f.read(f.cfg.RestoreJournal) != string(evidence) {
			t.Fatal("journal changed by a rejected acknowledgement")
		}
	}
	result, err := f.m.acknowledgeRestoreRecovery(restoreID, f.hostname())
	mustNotFail(t, err)
	archived := f.read(result.Evidence)
	if !sameJSON(archived, string(evidence)) {
		t.Fatalf("archived evidence differs:\n%s\n%s", archived, evidence)
	}
	other, err := NewRestoreID("b" + restoreID[1:])
	mustNotFail(t, err)
	mustNotFail(t, f.m.restoreJournalUpdate("preparing", func(r *journalRecord) { r.RestoreID = &other }))
	record := f.journal()
	for _, stale := range []string{"primaryError", "unitSnapshot"} {
		if _, present := record[stale]; present {
			t.Fatalf("%s survived a new restore", stale)
		}
	}
	f.m.cfg.RollbackRetainCount = 0
	mustNotFail(t, f.m.pruneRollbacks(""))
	if _, err := os.Stat(rollback); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rollback bundle stayed pinned after acknowledgement")
	}
}

func TestAcknowledgementRejectsMalformedRestoreID(t *testing.T) {
	f := newFixture(t, "")
	f.seedRecovery("manual-recovery-required")
	_, err := f.m.acknowledgeRestoreRecovery("ABCDEFABCDEFABCDEFABCDEF", f.hostname())
	mustFail(t, err, "Invalid restore ID")
	_, err = f.m.acknowledgeRestoreRecovery("aaaa", f.hostname())
	mustFail(t, err, "Invalid restore ID")
}

func TestInterruptionPersistsRollbackAndUnitSnapshotBeforeActions(t *testing.T) {
	for action, phase := range map[string]string{"export": "capturing-rollback", "stop": "quiescing"} {
		t.Run(action, func(t *testing.T) {
			f := newFixture(t, "")
			registry := pathRegistry(f, 3)
			f.m.cfg.RegistryJSON = &registry
			public, bundle := f.simpleBundle()
			mustNotFail(t, os.WriteFile(public, []byte("current"), 0o644))
			f.m.fn.captureUnits = func([]string) (UnitSnapshot, error) { return UnitSnapshot{{"app.service", true}}, nil }
			switch action {
			case "export":
				f.m.fn.exportBundle = func(string, bool, *bool) (*Manifest, error) { panic(interrupted{}) }
			default:
				f.m.fn.stopUnits = func(UnitSnapshot) error { panic(interrupted{}) }
			}
			expectInterrupt(t, func() {
				_, _ = f.restore(bundle, RestoreOptions{AllowPartial: true})
			})
			journal := f.journal()
			if journal["status"] != phase || !reflect.DeepEqual(journal["unitSnapshot"], map[string]any{"app.service": true}) || journal["rollbackBundle"] == nil {
				t.Fatalf("journal = %v", journal)
			}
			if action == "stop" {
				f.m.cfg.RollbackRetainCount = 0
				mustNotFail(t, f.m.pruneRollbacks(""))
				if _, err := os.Stat(journal["rollbackBundle"].(string)); err != nil {
					t.Fatal("interrupted restore lost its rollback bundle")
				}
			}
		})
	}
}

func TestInterruptionAfterPathApplyPinsValidRollback(t *testing.T) {
	f := newFixture(t, "")
	registry := pathRegistry(f, 3)
	f.m.cfg.RegistryJSON = &registry
	public, bundle := f.simpleBundle()
	mustNotFail(t, os.WriteFile(public, []byte("current"), 0o644))
	rollbackDigest, err := hashPath(public)
	mustNotFail(t, err)
	update := f.m.restoreJournalUpdate
	f.m.fn.journalUpdate = func(status string, apply func(*journalRecord)) error {
		if status == "state-applied" {
			panic(interrupted{})
		}
		return update(status, apply)
	}
	f.m.fn.captureUnits = func([]string) (UnitSnapshot, error) { return UnitSnapshot{{"app.service", true}}, nil }
	f.m.fn.stopUnits = func(UnitSnapshot) error { return nil }
	expectInterrupt(t, func() { _, _ = f.restore(bundle, RestoreOptions{AllowPartial: true}) })
	if got := f.read(public); got != "saved" {
		t.Fatalf("public = %q", got)
	}
	journal := f.journal()
	if journal["status"] != "quiesced" || !reflect.DeepEqual(journal["unitSnapshot"], map[string]any{"app.service": true}) {
		t.Fatalf("journal = %v", journal)
	}
	rollback := journal["rollbackBundle"].(string)
	mustNotFail(t, os.Chtimes(rollback, time.Unix(1, 0), time.Unix(1, 0)))
	old := filepath.Join(filepath.Dir(rollback), "rollback-1-unused.tar.gz")
	mustNotFail(t, os.WriteFile(old, nil, 0o600))
	mustNotFail(t, os.Chtimes(old, time.Unix(1, 0), time.Unix(1, 0)))
	f.m.cfg.RollbackRetainCount, f.m.cfg.RollbackRetainSeconds = 0, 1
	mustNotFail(t, f.m.pruneRollbacks(""))
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unpinned rollback was kept")
	}
	manifest, err := f.m.validateBundle(rollback)
	mustNotFail(t, err)
	for _, entry := range manifest.Entries {
		if entry.Name == an("public") && entry.Digest.String() != rollbackDigest {
			t.Fatalf("rollback digest = %s, want %s", entry.Digest, rollbackDigest)
		}
	}
	mustFail(t, f.m.requireResolvedRestore(), "recovery")
}

func TestFailedAcknowledgementArchiveDoesNotReleaseRecovery(t *testing.T) {
	f := newFixture(t, "")
	_, evidence := f.seedRecovery("manual-recovery-required")
	mustNotFail(t, os.WriteFile(filepath.Join(filepath.Dir(f.cfg.RestoreJournal), "restore-recovery"), []byte("blocked"), 0o600))
	if _, err := f.m.acknowledgeRestoreRecovery("aaaaaaaaaaaaaaaaaaaaaaaa", f.hostname()); err == nil {
		t.Fatal("acknowledged without archiving the evidence")
	}
	if f.read(f.cfg.RestoreJournal) != string(evidence) {
		t.Fatal("journal changed")
	}
}

func TestArchiveDirectoryIsDurableBeforeAcknowledgement(t *testing.T) {
	f := newFixture(t, "")
	_, evidence := f.seedRecovery("manual-recovery-required")
	archive := filepath.Join(filepath.Dir(f.cfg.RestoreJournal), "restore-recovery", "aaaaaaaaaaaaaaaaaaaaaaaa.json")
	var events []string
	f.m.fn.syncDirectory = func(path string) error {
		if path != filepath.Dir(f.cfg.RestoreJournal) {
			t.Errorf("synced %s", path)
		}
		if !sameJSON(f.read(archive), string(evidence)) || f.read(f.cfg.RestoreJournal) != string(evidence) {
			t.Error("archive or journal not in the expected state at sync time")
		}
		events = append(events, "archive-parent-synced")
		return nil
	}
	update := f.m.restoreJournalUpdate
	f.m.fn.journalUpdate = func(status string, apply func(*journalRecord)) error {
		if !reflect.DeepEqual(events, []string{"archive-parent-synced"}) {
			t.Errorf("journal updated before the archive was durable: %v", events)
		}
		events = append(events, status)
		return update(status, apply)
	}
	_, err := f.m.acknowledgeRestoreRecovery("aaaaaaaaaaaaaaaaaaaaaaaa", f.hostname())
	mustNotFail(t, err)
	if !reflect.DeepEqual(events, []string{"archive-parent-synced", "recovery-acknowledged"}) {
		t.Fatalf("events = %v", events)
	}
}

func TestFailedOrInterruptedArchiveSyncKeepsRecoveryBlockAndPin(t *testing.T) {
	for _, mode := range []string{"error", "interrupt"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, "")
			rollback, evidence := f.seedRecovery("manual-recovery-required")
			f.m.fn.syncDirectory = func(string) error {
				if mode == "interrupt" {
					panic(interrupted{})
				}
				return errors.New("directory sync failed")
			}
			attempt := func() { _, _ = f.m.acknowledgeRestoreRecovery("aaaaaaaaaaaaaaaaaaaaaaaa", f.hostname()) }
			if mode == "interrupt" {
				expectInterrupt(t, attempt)
			} else if _, err := f.m.acknowledgeRestoreRecovery("aaaaaaaaaaaaaaaaaaaaaaaa", f.hostname()); err == nil {
				t.Fatal("acknowledged despite a failed directory sync")
			}
			if f.read(f.cfg.RestoreJournal) != string(evidence) {
				t.Fatal("journal changed")
			}
			if !isStateError(f.m.requireResolvedRestore()) {
				t.Fatal("recovery block was released")
			}
			f.m.cfg.RollbackRetainCount = 0
			mustNotFail(t, f.m.pruneRollbacks(""))
			if _, err := os.Stat(rollback); err != nil {
				t.Fatal("pinned rollback was pruned")
			}
		})
	}
}

func useOperationRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "operations")
	mustNotFail(t, os.Mkdir(root, 0o770))
	mustNotFail(t, os.Chmod(root, 0o770))
	previous := oplock.OperationRoot
	oplock.OperationRoot = root
	t.Cleanup(func() { oplock.OperationRoot = previous })
	return root
}

func TestCoordinationUsesParentProofOrApplianceLock(t *testing.T) {
	useOperationRoot(t)
	t.Setenv(oplock.CoordinationTokenEnv, "")
	ran := 0
	none := func(string) (string, bool) { return "", false }

	mustNotFail(t, coordinated(none, "state-export", oplock.Options{}, func() error {
		ran++
		state, err := oplock.OperationState()
		if err != nil || !reflect.DeepEqual(state.BusyClasses, []string{"appliance"}) {
			t.Fatalf("lock not held inside the operation: %v %v", state, err)
		}
		return nil
	}))

	holder, err := oplock.Acquire("outer", []string{"appliance"}, oplock.Options{})
	mustNotFail(t, err)
	defer holder.Release()
	token := func(string) (string, bool) { return holder.Active.CoordinationToken, true }
	mustNotFail(t, coordinated(token, "state-restore", oplock.Options{}, func() error { ran++; return nil }))
	forged := func(string) (string, bool) { return "00000000000000000000000000000000", true }
	err = coordinated(forged, "state-export", oplock.Options{}, func() error { t.Fatal("ran with a forged proof"); return nil })
	if err == nil {
		t.Fatal("forged coordination proof accepted")
	}
	if ran != 2 {
		t.Fatalf("ran = %d", ran)
	}
}

func TestRecoveryAndPruningCommandsHoldApplianceLock(t *testing.T) {
	root := useOperationRoot(t)
	t.Setenv(oplock.CoordinationTokenEnv, "")
	f := newFixture(t, "")
	cases := map[string][]string{
		"acknowledge-recovery": {"acknowledge-recovery", "--restore-id", "aaaaaaaaaaaaaaaaaaaaaaaa", "--confirm-host", f.hostname()},
		"prune-rollbacks":      {"prune-rollbacks"},
	}
	env := func(key string) (string, bool) {
		switch key {
		case "NAS_STATE_ROLLBACK_ROOT":
			return f.cfg.RollbackRoot, true
		case "NAS_STATE_RESTORE_JOURNAL":
			return f.cfg.RestoreJournal, true
		case "NAS_STATE_RUNTIME_ROOT":
			return f.cfg.RuntimeRoot, true
		case "NAS_STATE_ALLOW_UNPRIVILEGED":
			return "1", true
		}
		return "", false
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			f.seedRecovery("manual-recovery-required")
			lock, err := os.OpenFile(filepath.Join(root, oplock.LockPathName), os.O_RDWR|os.O_CREATE, 0o660)
			mustNotFail(t, err)
			mustNotFail(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			var stdout, stderr bytes.Buffer
			if code := Run(args, env, &stdout, &stderr); code != 1 || !bytes.Contains(stderr.Bytes(), []byte("Another privileged operation")) {
				t.Fatalf("held lock: code=%d stderr=%q", code, stderr.String())
			}
			mustNotFail(t, lock.Close())
			stdout.Reset()
			stderr.Reset()
			if code := Run(args, env, &stdout, &stderr); code != 0 {
				t.Fatalf("code=%d stderr=%q", code, stderr.String())
			}
		})
	}
}

func sameJSON(left, right string) bool {
	var a, b any
	return json.Unmarshal([]byte(left), &a) == nil && json.Unmarshal([]byte(right), &b) == nil && reflect.DeepEqual(a, b)
}

func TestExportWaitsOnlyWhenAsked(t *testing.T) {
	root := useOperationRoot(t)
	t.Setenv(oplock.CoordinationTokenEnv, "")
	f := newFixture(t, "")
	registry := registryJSON(t, pathSpec("live", f.write("live", "x", 0o640), false, false, "0640"))
	env := func(key string) (string, bool) {
		value, ok := map[string]string{
			"NAS_STATE_RUNTIME_ROOT": f.cfg.RuntimeRoot, "NAS_STATE_ALLOW_UNPRIVILEGED": "1",
			"NAS_STATE_SIGNING_KEY": f.cfg.SigningKeyPath, "NAS_STATE_REGISTRY_JSON": registry, "NAS_STATE_EXPORT_QUIESCE": "0",
		}[key]
		return value, ok
	}
	lock, err := os.OpenFile(filepath.Join(root, oplock.LockPathName), os.O_RDWR|os.O_CREATE, 0o660)
	mustNotFail(t, err)
	mustNotFail(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	bundle := f.path("bundle.tar.gz")
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"export", bundle}, env, &stdout, &stderr); code != 1 {
		t.Fatalf("export beside another operation: %d %s", code, &stderr)
	}
	time.AfterFunc(100*time.Millisecond, func() { _ = lock.Close() })
	if code := Run([]string{"export", "--wait", bundle}, env, &stdout, &stderr); code != 0 {
		t.Fatalf("export --wait: %d %s", code, &stderr)
	}
}
