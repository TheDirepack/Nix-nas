package nassetup

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setupkp"
)

func TestCompletedFirstStartGuard(t *testing.T) {
	complete := func(extra ...func(map[string]any)) map[string]any {
		return journalDocument("complete", "", extra...)
	}
	cases := []struct {
		name    string
		state   any
		journal any
		corrupt bool
		block   bool
	}{
		{"complete state", map[string]any{"schemaVersion": 2, "status": "complete"}, nil, false, true},
		{"completed journal without state", nil, complete(), false, true},
		{"completed journal other workflow", nil, complete(func(d map[string]any) { d["workflow"] = "other-workflow" }), false, true},
		{"completed journal missing workflow", nil, complete(func(d map[string]any) { delete(d, "workflow") }), false, true},
		{"completed journal wrong schema", nil, complete(func(d map[string]any) { d["schemaVersion"] = 7 }), false, true},
		{"completed journal empty workflow", nil, complete(func(d map[string]any) { d["workflow"] = "" }), false, true},
		{"state without status", map[string]any{"schemaVersion": 2}, nil, false, true},
		{"state with list status", map[string]any{"status": []any{}}, nil, false, true},
		{"state with object status", map[string]any{"status": map[string]any{}}, nil, false, true},
		{"state with null status", map[string]any{"status": nil}, nil, false, true},
		{"state with numeric status", map[string]any{"status": 7}, nil, false, true},
		{"state pending", map[string]any{"status": "pending"}, nil, false, true},
		{"state failed", map[string]any{"status": "failed"}, nil, false, true},
		{"corrupt state", nil, nil, true, true},
		{"state complete journal resuming", map[string]any{"status": "complete"}, journalDocument("resuming", ""), false, true},
		{"cancelled journal is reusable", nil, journalDocument("cancelled", ""), false, false},
		{"resuming journal without state", nil, journalDocument("resuming", ""), false, false},
		{"pending journal without state", nil, journalDocument("pending", ""), false, false},
		{"journal unknown status", nil, journalDocument("unknown", ""), false, true},
		{"incomplete foreign journal", nil, journalDocument("running", "", func(d map[string]any) { d["workflow"] = "other" }), false, true},
		{"nothing", nil, nil, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			if tc.corrupt {
				mustOK(t, os.WriteFile(s.Cfg.StatePath, []byte("{invalid-json"), 0o600))
			} else if tc.state != nil {
				writeJSON(t, s.Cfg.StatePath, tc.state)
			}
			if tc.journal != nil {
				writeJSON(t, s.Cfg.JournalPath, tc.journal)
			}
			err := s.rejectCompletedFirstStart()
			if tc.block != (err != nil) {
				t.Fatalf("block=%v err=%v", tc.block, err)
			}
			// The locked entry point must fail before any storage, credential or identity work.
			if tc.block {
				_, err = s.firstStartLocked(FirstStartArgs{})
				if err == nil {
					t.Fatal("the locked flow must refuse")
				}
				if len(runner.calls) != 0 {
					t.Fatalf("mutation before the guard: %v", runner.lines())
				}
			}
		})
	}
}

func TestFirstStartAdmissionReadsWithoutMutating(t *testing.T) {
	for _, tc := range []struct {
		name    string
		journal any
		corrupt bool
		want    int
	}{
		{"clean", nil, false, 0},
		{"incomplete", journalDocument("running", ""), false, 0},
		{"complete", journalDocument("complete", ""), false, 1},
		{"corrupt", nil, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			if tc.journal != nil {
				writeJSON(t, s.Cfg.JournalPath, tc.journal)
			}
			if tc.corrupt {
				mustOK(t, os.WriteFile(s.Cfg.JournalPath, []byte("{"), 0o600))
			}
			code, _, _ := runCLI(t, s, "", "check-first-start-admission")
			if code != tc.want || len(runner.calls) != 0 {
				t.Fatalf("code=%d calls=%v", code, runner.lines())
			}
		})
	}
}

func TestCompletedJournalWithUnsupportedSchemaCannotReplaceItself(t *testing.T) {
	s, _, _ := newTestSetup(t)
	writeJSON(t, s.Cfg.JournalPath, map[string]any{"schemaVersion": 7, "workflow": Workflow, "status": "complete"})
	_, err := opjournal.Open(s.Cfg.JournalPath, "identity-sync", "fingerprint", nil)
	mustErr(t, err, "schemaVersion")
	if readJSON(t, s.Cfg.JournalPath)["schemaVersion"] != float64(7) {
		t.Fatal("the journal must not be replaced")
	}
}

func completedReport(digest string) setupReport {
	return setupReport{SchemaVersion: 1, Status: "complete", PlanDigest: mustDigest(digest), CompletedAt: 1_700_000_000, DurationSeconds: 12,
		Storage: storageResult{Pool: testPool, Dataset: testDataset}, LocalAdministrator: adminReport{Username: mustUserPanic("nasadmin")}}
}

func mustUserPanic(name string) Username {
	u, err := NewUsername(name)
	if err != nil {
		panic(err)
	}
	return u
}

func TestCrashBetweenStateWriteAndFinalStateRecordStillRecovers(t *testing.T) {
	s, _, _ := newTestSetup(t)
	report := completedReport("a")
	_, err := opjournal.Open(s.Cfg.JournalPath, Workflow, "digest", map[string]any{"planDigest": report.PlanDigest.String()})
	mustOK(t, err)
	mustOK(t, s.finishInterruptedSetupJournal(&report))
	finished := readJSON(t, s.Cfg.JournalPath)
	if finished["status"] != "complete" || finished["steps"].(map[string]any)["final-state"].(map[string]any)["status"] != "complete" {
		t.Fatalf("%v", finished)
	}
	if finished["result"].(map[string]any)["planDigest"] != report.PlanDigest.String() {
		t.Fatalf("%v", finished["result"])
	}
}

func TestAcknowledgedCompletionRecoveryIsIdempotent(t *testing.T) {
	s, _, _ := newTestSetup(t)
	report := completedReport("a")
	journal, err := opjournal.Open(s.Cfg.JournalPath, Workflow, "digest", map[string]any{"planDigest": report.PlanDigest.String()})
	mustOK(t, err)
	mustOK(t, journal.StartStep("final-state"))
	mustOK(t, journal.FailStep("final-state", "completion interrupted", true))
	_, err = opjournal.AcknowledgeManualRecovery(s.Cfg.JournalPath, Workflow, "reviewed completion")
	mustOK(t, err)
	mustOK(t, s.finishInterruptedSetupJournal(&report))
	mustOK(t, s.finishInterruptedSetupJournal(&report))
	if got := readJSON(t, s.Cfg.JournalPath)["status"]; got != "complete" {
		t.Fatalf("status = %v", got)
	}
}

func TestAcknowledgedCompletionRequiresMatchingEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		digest any
		step   string
	}{
		{"different plan", "different", "final-state"},
		{"malformed plan", map[string]any{}, "final-state"},
		{"different step", "a", "storage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := newTestSetup(t)
			report := completedReport("a")
			digest := tc.digest
			if tc.name == "different step" {
				digest = report.PlanDigest.String()
			}
			journal, err := opjournal.Open(s.Cfg.JournalPath, Workflow, "digest", map[string]any{"planDigest": digest})
			mustOK(t, err)
			mustOK(t, journal.StartStep(tc.step))
			mustOK(t, journal.FailStep(tc.step, "interrupted", true))
			_, err = opjournal.AcknowledgeManualRecovery(s.Cfg.JournalPath, Workflow, "reviewed")
			mustOK(t, err)
			mustErr(t, s.finishInterruptedSetupJournal(&report), "does not match")
			if got := readJSON(t, s.Cfg.JournalPath)["status"]; got != "reconciled" {
				t.Fatalf("status = %v", got)
			}
		})
	}
}

func TestManualRecoveryJournalIsNotCompletedFromState(t *testing.T) {
	s, _, _ := newTestSetup(t)
	journal, err := opjournal.Open(s.Cfg.JournalPath, Workflow, "digest", nil)
	mustOK(t, err)
	mustOK(t, journal.Fail("storage probe failed", true))
	report := completedReport("a")
	mustErr(t, s.finishInterruptedSetupJournal(&report), "manual recovery")
	if readJSON(t, s.Cfg.JournalPath)["status"] != "manual-recovery-required" {
		t.Fatal("the journal must stay blocked")
	}
	writeJSON(t, s.Cfg.JournalPath, map[string]any{"schemaVersion": 1, "workflow": "other", "status": "running"})
	mustErr(t, s.finishInterruptedSetupJournal(&report), "another operation")
}

func TestCompletedStateAndJournalMustAgree(t *testing.T) {
	s, _, _ := newTestSetup(t)
	report := completedReport("a")
	journal, err := opjournal.Open(s.Cfg.JournalPath, Workflow, "fingerprint", nil)
	mustOK(t, err)
	mustOK(t, journal.StartStep("final-state"))
	mustOK(t, journal.CompleteStep("final-state", nil))
	mustOK(t, journal.Complete(map[string]any{"planDigest": mustDigest("b").String()}))
	mustErr(t, s.finishInterruptedSetupJournal(&report), "does not match")
}

func TestCorruptOrUnreadableStateFailsClosedWithoutRestartingSetup(t *testing.T) {
	for name, prepare := range map[string]func(path string){
		"corrupt":    func(path string) { mustOK(t, os.WriteFile(path, []byte("{not json"), 0o600)) },
		"unreadable": func(path string) { mustOK(t, os.Mkdir(path, 0o700)) },
	} {
		t.Run(name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			locked := false
			s.Acquire = func(string, []string, bool, func() error) error { locked = true; return nil }
			prepare(s.Cfg.StatePath)
			_, err := s.FirstStart(FirstStartArgs{})
			mustErr(t, err, map[string]string{"corrupt": "corrupt", "unreadable": "unreadable"}[name])
			if locked || len(runner.calls) != 0 {
				t.Fatal("neither the lock nor any command may run")
			}
		})
	}
}

func TestAbsentStatePermitsTheFirstStart(t *testing.T) {
	f := newFirstStartFixture(t)
	if recorded, err := f.s.completedSetupReport(); err != nil || recorded != nil {
		t.Fatalf("%v %v", recorded, err)
	}
	_, err := f.s.FirstStart(f.args)
	mustOK(t, err)
}

func TestCompletedStateWithInterruptedJournalFinishesTheJournal(t *testing.T) {
	f := newFirstStartFixture(t)
	report := completedReport(strings.Repeat("a", 1))
	report.PlanDigest = f.args.ConfirmPlanDigest
	encoded, _ := json.Marshal(report)
	mustOK(t, os.WriteFile(f.s.Cfg.StatePath, encoded, 0o600))
	writeJSON(t, f.s.Cfg.JournalPath, journalDocument("running", "final-state", func(d map[string]any) {
		d["metadata"] = map[string]any{"planDigest": report.PlanDigest.String()}
		d["steps"] = map[string]any{"final-state": map[string]any{"status": "complete", "result": map[string]any{}}}
	}))
	locked := 0
	f.s.Acquire = func(_ string, _ []string, _ bool, fn func() error) error { locked++; return fn() }
	got, err := f.s.FirstStart(f.args)
	mustOK(t, err)
	if got.Status != "complete" || locked != 1 {
		t.Fatalf("%+v", got)
	}
	if journal := readJSON(t, f.s.Cfg.JournalPath); journal["status"] != "complete" {
		t.Fatalf("%v", journal["status"])
	}
	if published := readJSON(t, f.s.Cfg.FirstStartStatusPath); published["status"] == nil {
		t.Fatal("health must be republished after recovery")
	}
	if f.runner.findLine("nas-secrets init") != nil {
		t.Fatal("completed setup must not replay mutations")
	}
}

func TestCompletedStateRequiresAcknowledgementAndMatchingPlan(t *testing.T) {
	f := newFirstStartFixture(t)
	report := completedReport("a")
	report.PlanDigest = f.args.ConfirmPlanDigest
	encoded, _ := json.Marshal(report)
	mustOK(t, os.WriteFile(f.s.Cfg.StatePath, encoded, 0o600))
	writeJSON(t, f.s.Cfg.JournalPath, journalDocument("manual-recovery-required", "storage"))
	_, err := f.s.FirstStart(f.args)
	mustErr(t, err, "acknowledge manual recovery")
	writeJSON(t, f.s.Cfg.JournalPath, journalDocument("running", ""))
	mustOK(t, os.WriteFile(f.args.Config, []byte(strings.Replace(testConfig, `"createPool":false`, `"createPool":false,"ashift":13`, 1)), 0o600))
	_, err = f.s.FirstStart(f.args)
	mustErr(t, err, "different plan")
}

func TestCompletedStateIsRecheckedInsideTheLock(t *testing.T) {
	f := newFirstStartFixture(t)
	report := completedReport("a")
	report.PlanDigest = f.args.ConfirmPlanDigest
	encoded, _ := json.Marshal(report)
	f.s.Acquire = func(_ string, _ []string, _ bool, fn func() error) error {
		// Another worker finishes first start between the pre-lock read and the lock.
		mustOK(t, os.WriteFile(f.s.Cfg.StatePath, encoded, 0o600))
		return fn()
	}
	got, err := f.s.FirstStart(f.args)
	mustOK(t, err)
	if got.Status != "complete" || f.runner.findLine("nas-secrets init") != nil {
		t.Fatalf("the locked recheck must reuse the recorded report: %+v", got)
	}
}

func TestBusyLockFailsFirstStart(t *testing.T) {
	s, _, _ := newTestSetup(t)
	s.Acquire = func(string, []string, bool, func() error) error {
		return &oplock.OperationBusyError{Message: "Another privileged operation conflicts with first-start"}
	}
	_, err := s.FirstStart(FirstStartArgs{})
	if err == nil {
		t.Fatal("a busy lock must fail")
	}
}

func TestVerifyOrCreateDatabaseMapsArguments(t *testing.T) {
	cases := []struct {
		name      string
		create    bool
		encrypted bool
		keyFile   string
		wantMode  setupkp.Mode
		wantData  setupkp.DatasetEncryption
	}{
		{"verify only", false, false, "", setupkp.VerifyOnly, setupkp.DatasetUnencrypted},
		{"create unencrypted", true, false, "", setupkp.Create, setupkp.DatasetUnencrypted},
		{"create with encrypted dataset and key file", true, true, "/key", setupkp.Create, setupkp.DatasetEncrypted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			s.Cfg.KeepassKeyFile = tc.keyFile
			s.Cfg.KeepassDatabase = "/var/lib/nas-control-plane/nas-secrets/NAS.kdbx"
			writeJSON(t, s.Cfg.AdminStatePath, map[string]any{"username": "nasadmin"})
			runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
				switch argv[0] {
				case "zfs":
					return Completed{}, nil
				case "systemd-run":
					if tc.encrypted {
						return ok("aes-256-gcm\n"), nil
					}
					return ok("off\n"), nil
				}
				return Completed{}, nil
			}
			var seen *setupkp.Database
			var mode setupkp.Mode
			var dataset setupkp.DatasetEncryption
			var adminSeen bool
			s.VerifyDatabase = func(db *setupkp.Database, m setupkp.Mode, _ secret.KeePassPassword, admin *secret.Secret, d setupkp.DatasetEncryption) (setupkp.Result, error) {
				seen, mode, dataset, adminSeen = db, m, d, admin != nil
				return setupkp.Result{Name: "created", Kept: "/kept"}, nil
			}
			admin := newSecret("administrator-password")
			got, err := s.verifyOrCreateDatabase(keepassPassword(t, "correct horse battery staple"), tc.create, &admin)
			mustOK(t, err)
			if got != (databaseResult{"created", "/kept"}) || mode != tc.wantMode || dataset != tc.wantData || !adminSeen {
				t.Fatalf("%+v %v %v", got, mode, dataset)
			}
			if seen.Path.String() != s.Cfg.KeepassDatabase || seen.Owner.String() != "nasadmin" || (tc.keyFile != "") != (seen.KeyFile != nil) {
				t.Fatalf("%+v", seen)
			}
		})
	}
	s, _, _ := newTestSetup(t)
	s.VerifyDatabase = func(*setupkp.Database, setupkp.Mode, secret.KeePassPassword, *secret.Secret, setupkp.DatasetEncryption) (setupkp.Result, error) {
		return setupkp.Result{}, os.ErrNotExist
	}
	_, err := s.verifyOrCreateDatabase(keepassPassword(t, "correct horse battery staple"), true, nil)
	mustErr(t, err, "file does not exist")
	s.VerifyDatabase = func(*setupkp.Database, setupkp.Mode, secret.KeePassPassword, *secret.Secret, setupkp.DatasetEncryption) (setupkp.Result, error) {
		return setupkp.Result{Name: "unknown"}, nil
	}
	_, err = s.verifyOrCreateDatabase(keepassPassword(t, "correct horse battery staple"), true, nil)
	mustErr(t, err, "unexpected result")
}

func TestKeepassStrengthIsEnforcedBeforeAnyWork(t *testing.T) {
	_, err := setupconfig.ValidateKeePassPasswordStrength(newSecret("short"), nil)
	mustErr(t, err, "at least 16")
	same := newSecret("Same Password For Both")
	_, err = setupconfig.ValidateKeePassPasswordStrength(same, ptr(newSecret("same password for both")))
	mustErr(t, err, "differ from the administrator")
}

func ptr[T any](v T) *T { return &v }
