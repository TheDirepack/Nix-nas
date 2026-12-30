package nassetup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// readyHost answers pool, dataset and mount probes.
func readyHost(runner *fakeRunner, poolPresent bool) {
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		switch {
		case argv[0] == "zpool" || argv[0] == "zfs":
			if poolPresent {
				return Completed{}, nil
			}
			return Completed{ReturnCode: 1}, nil
		}
		return Completed{}, nil
	}
}

func statusFixture(t *testing.T, journal any, withConfig bool) (firstStartStatus, *Setup, *fakeRunner) {
	t.Helper()
	s, runner, root := newTestSetup(t)
	readyHost(runner, true)
	config := filepath.Join(root, "first-start.json")
	if withConfig {
		mustOK(t, os.WriteFile(config, []byte(testConfig), 0o600))
	}
	switch value := journal.(type) {
	case string:
		mustOK(t, os.WriteFile(s.Cfg.JournalPath, []byte(value), 0o600))
	case nil:
	default:
		writeJSON(t, s.Cfg.JournalPath, value)
	}
	status, err := s.firstStartStatus(config)
	mustOK(t, err)
	return status, s, runner
}

func TestPrepareStatusReportsThePlan(t *testing.T) {
	status, _, _ := statusFixture(t, nil, true)
	if status.Status != "ready" || *status.AccountCount != 0 || !status.RequiresPassword ||
		*status.RequiresDestructiveConfirmation || !status.Storage.PoolPresent || status.SetupJournal != nil {
		t.Fatalf("%+v", status)
	}
	if _, err := NewPlanDigest(status.PlanDigest); err != nil {
		t.Fatalf("the plan digest must be a typed digest: %v", err)
	}
	encoded, _ := json.Marshal(status)
	if strings.Contains(string(encoded), "featureCount") {
		t.Fatal("features are gone")
	}
}

func TestManualRecoveryJournalIsReportedBeforeSubmission(t *testing.T) {
	status, _, _ := statusFixture(t, journalDocument("manual-recovery-required", "identity-database-regeneration"), true)
	if status.Status != "manual-recovery-required" || status.PlanDigest != "" {
		t.Fatalf("a blocked plan must not be confirmable: %+v", status)
	}
	want := journalSummary{SchemaVersion: 1, Workflow: Workflow, Status: "manual-recovery-required"}
	if status.SetupJournal.Workflow != want.Workflow || *status.SetupJournal.Step != "identity-database-regeneration" || *status.SetupJournal.UpdatedAt != 1700000000 {
		t.Fatalf("%+v", status.SetupJournal)
	}
	for _, fragment := range []string{"identity-database-regeneration", "reconcile-first-start"} {
		if !strings.Contains(status.Message, fragment) {
			t.Fatalf("%s missing from %q", fragment, status.Message)
		}
	}
	encoded, _ := json.Marshal(status)
	if strings.Contains(string(encoded), "SECRET-BEARING") {
		t.Fatal("step errors stay in the journal")
	}
}

func TestInterruptedStorageIsBlockedEvenWhenMountIsHealthy(t *testing.T) {
	status, _, _ := statusFixture(t, journalDocument("running", "storage"), true)
	if status.Status != "manual-recovery-required" || status.PlanDigest != "" {
		t.Fatalf("%+v", status)
	}
}

func TestInterruptedAndAcknowledgedJournalsRemainResumable(t *testing.T) {
	for _, state := range []string{"failed", "reconciled", "running"} {
		status, _, _ := statusFixture(t, journalDocument(state, "identity-accounts"), true)
		if status.Status != "ready" || status.SetupJournal.Status != state || *status.SetupJournal.Step != "identity-accounts" {
			t.Errorf("%s: %+v", state, status)
		}
	}
	for _, journal := range []any{nil, journalDocument("complete", ""), journalDocument("cancelled", "")} {
		status, _, _ := statusFixture(t, journal, true)
		if status.Status != "ready" || status.SetupJournal != nil {
			t.Errorf("%v: %+v", journal, status)
		}
	}
}

func TestPrepareStatusSaysWhichPasswordsAreTaken(t *testing.T) {
	unverified := func(document map[string]any) { delete(document, "passwordVerifier") }
	beforeAnyStep := func(document map[string]any) {
		document["passwordVerifier"] = map[string]any{"salt": "x"}
	}
	for _, tc := range []struct {
		name       string
		journal    any
		withConfig bool
		status     string
		mode       firststartrule.PasswordMode
	}{
		{"no run", nil, true, "ready", firststartrule.FreshPasswords},
		{"completed journal", journalDocument("complete", ""), true, "ready", firststartrule.FreshPasswords},
		{"abandoned run", journalDocument("cancelled", ""), true, "ready", firststartrule.FreshPasswords},
		{"no verifier and no step", journalDocument("failed", ""), true, "ready", firststartrule.FreshPasswords},
		{"verifier before any step", journalDocument("failed", "", beforeAnyStep), true, "ready", firststartrule.ResumePasswords},
		{"verifier and steps", journalDocument("failed", "identity-accounts"), true, "ready", firststartrule.ResumePasswords},
		{"manual recovery", journalDocument("manual-recovery-required", "identity-accounts"), true, "manual-recovery-required", firststartrule.ResumePasswords},
		{"no plan yet", journalDocument("failed", "identity-accounts"), false, "configuration-missing", firststartrule.ResumePasswords},
		{"steps without verifier", journalDocument("failed", "identity-accounts", unverified), true, "journal-invalid", firststartrule.BlockedPasswords},
		{"manual recovery without verifier", journalDocument("manual-recovery-required", "storage", unverified), true, "journal-invalid", firststartrule.BlockedPasswords},
	} {
		status, _, _ := statusFixture(t, tc.journal, tc.withConfig)
		if status.Status != tc.status || status.PasswordMode != tc.mode {
			t.Errorf("%s: %s with %q passwords: %s", tc.name, status.Status, status.PasswordMode, status.Message)
		}
		if tc.mode == firststartrule.BlockedPasswords && (status.PlanDigest != "" || status.SetupJournal == nil ||
			!strings.Contains(status.Message, "abandon-first-start")) {
			t.Errorf("%s: a run that cannot resume must not be confirmable and names the way out: %+v", tc.name, status)
		}
	}
}

func TestUnusableJournalBlocksSubmission(t *testing.T) {
	invalid, _, _ := statusFixture(t, "{not json", true)
	if invalid.Status != "journal-invalid" || invalid.PlanDigest != "" {
		t.Fatalf("%+v", invalid)
	}
	missingStatus := journalDocument("failed", "storage")
	delete(missingStatus, "status")
	for _, journal := range []map[string]any{
		journalDocument("running", "storage", func(d map[string]any) { d["workflow"] = "identity-accounts" }),
		journalDocument("failed", "storage", func(d map[string]any) { d["schemaVersion"] = 2 }),
		journalDocument("failed", "storage", func(d map[string]any) { d["schemaVersion"] = true }),
		journalDocument("failed", "storage", func(d map[string]any) { d["schemaVersion"] = 1.5 }),
		journalDocument("corrupted", "storage"),
		missingStatus,
	} {
		status, _, _ := statusFixture(t, journal, true)
		if status.Status != "manual-recovery-required" {
			t.Errorf("%v: %s", journal, status.Status)
		}
	}
}

func TestRecoveryOutranksAMissingPlan(t *testing.T) {
	status, _, _ := statusFixture(t, journalDocument("manual-recovery-required", "identity-accounts"), false)
	if status.Status != "manual-recovery-required" {
		t.Fatalf("%s", status.Status)
	}
	if invalid, _, _ := statusFixture(t, "{not json", false); invalid.Status != "journal-invalid" {
		t.Fatalf("%s", invalid.Status)
	}
	if missing, _, _ := statusFixture(t, nil, false); missing.Status != "configuration-missing" {
		t.Fatalf("%s", missing.Status)
	}
}

func TestNonRootAdministratorReadsTheRootOnlyJournalThroughSudo(t *testing.T) {
	setupNonRoot := func(handler func([]string, RunOpts, string) (Completed, error)) (firstStartStatus, *fakeRunner) {
		s, runner, root := newTestSetup(t)
		s.Euid = func() int { return 1000 }
		s.Username = func() string { return SetupAdministrator }
		s.ReadFile = func(string) ([]byte, error) { return nil, os.ErrPermission }
		runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
			if hasInfix(argv, "cat") {
				return handler(argv, opts, input)
			}
			if argv[0] == "sudo" && argv[len(argv)-1] != "cat" && !hasInfix(argv, "cat") {
				return Completed{}, nil
			}
			return Completed{}, nil
		}
		config := filepath.Join(root, "first-start.json")
		mustOK(t, os.WriteFile(config, []byte(testConfig), 0o600))
		status, err := s.firstStartStatus(config)
		mustOK(t, err)
		return status, runner
	}
	document, _ := json.Marshal(journalDocument("manual-recovery-required", "identity-accounts"))
	status, runner := setupNonRoot(func([]string, RunOpts, string) (Completed, error) { return ok(string(document)), nil })
	call := runner.findLine("cat -- " + "")
	if call == nil || !strings.HasPrefix(call.line(), "sudo -n -- cat -- ") || call.opts.Timeout.Seconds() != StatusStorageProbeSeconds {
		t.Fatalf("%v", runner.lines())
	}
	if status.Status != "manual-recovery-required" || *status.SetupJournal.Step != "identity-accounts" {
		t.Fatalf("%+v", status)
	}
	refused, _ := setupNonRoot(func([]string, RunOpts, string) (Completed, error) {
		return exit(1, "sudo: a password is required"), nil
	})
	if refused.Status != "journal-unreadable" || !strings.Contains(refused.Message, "a password is required") || refused.PlanDigest != "" {
		t.Fatalf("%+v", refused)
	}
}

func TestSudoStartFailureReportsAnUnreadableJournal(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	s.Euid = func() int { return 1000 }
	s.Username = func() string { return SetupAdministrator }
	s.ReadFile = func(string) ([]byte, error) { return nil, os.ErrPermission }
	_ = runner
	s.Runner = failingRunner{}
	_, err := s.loadSetupJournal()
	var unreadable *journalUnreadableError
	if !errors.As(err, &unreadable) || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("%v", err)
	}
}

type failingRunner struct{}

func (failingRunner) Exec([]string, RunOpts) (Completed, error) {
	return Completed{}, errors.New("no such file: sudo")
}

func TestFailedJobDocumentReportsABlockingJournal(t *testing.T) {
	s, _, _ := newTestSetup(t)
	writeJSON(t, s.Cfg.JournalPath, journalDocument("manual-recovery-required", "bootstrap-authority-retirement"))
	summary, recovery := s.firstStartJobRecovery()
	if recovery == nil || !recovery.Required || !strings.Contains(recovery.Message, "bootstrap-authority-retirement") || summary == nil {
		t.Fatalf("%+v %+v", summary, recovery)
	}
	if len(s.Runner.(*fakeRunner).calls) != 0 {
		t.Fatal("no storage probe is needed for a non-storage step")
	}
	writeJSON(t, s.Cfg.JournalPath, journalDocument("failed", "identity-accounts"))
	summary, recovery = s.firstStartJobRecovery()
	if recovery != nil || summary.Status != "failed" {
		t.Fatalf("%+v %+v", summary, recovery)
	}
	mustOK(t, os.WriteFile(s.Cfg.JournalPath, []byte("{"), 0o600))
	if _, recovery = s.firstStartJobRecovery(); recovery == nil || !strings.Contains(recovery.Message, "reconcile-first-start") {
		t.Fatalf("%+v", recovery)
	}
}

func TestStorageRecoveryRequiresStoppedHelperAndRecoveredPool(t *testing.T) {
	for _, tc := range []struct {
		active, pool bool
		want         string
	}{{true, true, "storage units to stop"}, {false, false, "Recover or import"}, {false, true, ""}} {
		s, runner, _ := newTestSetup(t)
		runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
			if argv[0] == "zpool" {
				return Completed{ReturnCode: map[bool]int{true: 0, false: 1}[tc.pool]}, nil
			}
			if hasPrefix(argv, []string{"systemctl", "list-units"}) && tc.active {
				return ok(StorageMutationUnit), nil
			}
			return Completed{}, nil
		}
		writeJSON(t, s.Cfg.JournalPath, journalDocument("running", "storage", func(d map[string]any) {
			d["metadata"] = map[string]any{"storageMutation": "create"}
		}))
		result, err := s.reconcileFirstStart("recovered the original pool")
		if tc.want == "" {
			mustOK(t, err)
			if result.Status != "reconciled" {
				t.Fatalf("%+v", result)
			}
			continue
		}
		mustErr(t, err, tc.want)
		if readJSON(t, s.Cfg.JournalPath)["status"] != "running" {
			t.Fatal("a refused recovery must not change the journal")
		}
	}
}

func TestAcknowledgementRepublishesFirstStartStatus(t *testing.T) {
	s, runner, root := newTestSetup(t)
	readyHost(runner, true)
	config := filepath.Join(root, "first-start.json")
	mustOK(t, os.WriteFile(config, []byte(testConfig), 0o600))
	writeJSON(t, s.Cfg.JournalPath, journalDocument("manual-recovery-required", "identity-accounts", func(d map[string]any) {
		d["metadata"] = map[string]any{"configPath": config}
	}))
	blocked, err := s.firstStartStatus(config)
	mustOK(t, err)
	if blocked.Status != "manual-recovery-required" {
		t.Fatalf("%+v", blocked)
	}
	result, err := s.reconcileFirstStart("repaired the Authentik database from the console")
	mustOK(t, err)
	if result.Status != "reconciled" || result.FirstStartStatus == nil || *result.FirstStartStatus != "ready" {
		t.Fatalf("%+v", result)
	}
	published := readJSON(t, s.Cfg.FirstStartStatusPath)
	if published["status"] != "ready" || published["setupJournal"].(map[string]any)["status"] != "reconciled" {
		t.Fatalf("%v", published)
	}
}

func TestACompletedSetupStaysComplete(t *testing.T) {
	s, runner, root := newTestSetup(t)
	readyHost(runner, true)
	config := filepath.Join(root, "first-start.json")
	mustOK(t, os.WriteFile(config, []byte(testConfig), 0o600))
	mustOK(t, os.WriteFile(s.Cfg.StatePath, []byte("{broken"), 0o600))
	if got, _ := s.firstStartStatus(config); got.Status != "state-invalid" {
		t.Fatalf("%s", got.Status)
	}
	// Neither a changed plan nor an unavailable pool undoes a finished setup.
	digest := strings.Repeat("0", 64)
	writeJSON(t, s.Cfg.StatePath, map[string]any{"status": "complete", "planDigest": digest, "completedAt": 5})
	runner.handler = func([]string, RunOpts, string) (Completed, error) { return Completed{ReturnCode: 1}, nil }
	for _, plan := range []string{testConfig, `{"schemaVersion":3}`} {
		mustOK(t, os.WriteFile(config, []byte(plan), 0o600))
		got, err := s.firstStartStatus(config)
		mustOK(t, err)
		if got.Status != "complete" || got.PlanDigest != digest || *got.CompletedAt != 5 || !strings.Contains(got.Message, "complete") {
			t.Fatalf("%+v", got)
		}
	}
}

func TestReadyStatusReportsADestructiveStoragePlan(t *testing.T) {
	s, runner, root := newTestSetup(t)
	readyHost(runner, false)
	sysDisk(t, s, root, deviceNumber(8, 16), "1", "2048")
	sysDisk(t, s, root, deviceNumber(8, 32), "2", "2048")
	s.Stat = func(path string) (FileStat, error) {
		switch path {
		case "/dev/a":
			return FileStat{IsBlock: true, Rdev: deviceNumber(8, 16)}, nil
		case "/dev/b":
			return FileStat{IsBlock: true, Rdev: deviceNumber(8, 32)}, nil
		}
		return FileStat{}, os.ErrNotExist
	}
	config := filepath.Join(root, "first-start.json")
	mustOK(t, os.WriteFile(config, []byte(`{"schemaVersion":2,"storage":{"createPool":true,"devices":["/dev/a","/dev/b"],"topology":"mirror","wipeDevices":true,"ashift":13},"accounts":[{"username":"alice"}]}`), 0o600))
	got, err := s.firstStartStatus(config)
	mustOK(t, err)
	if got.Status != "ready" || !*got.RequiresDestructiveConfirmation || got.Storage.Topology != "mirror" || got.Storage.Ashift != 13 ||
		*got.AccountCount != 1 {
		t.Fatalf("%+v", got)
	}
	if len(got.Storage.DeviceIdentities) != 2 || got.Storage.DeviceIdentities[0].MajorMinor != "8:16" ||
		got.Storage.DeviceIdentities[0].DiskSeq != "1" || got.Storage.DeviceIdentities[1].Size != "2048" {
		t.Fatalf("reviewed disk identities are not published: %+v", got.Storage)
	}
}

func TestStatusReportRuntimeAuthoritiesFailClosedOnCommandShapes(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	writeJSON(t, s.Cfg.StatePath, map[string]any{"status": "complete"})
	results := []Completed{exit(1, "denied"), ok("{")}
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if argv[0] == "test" {
			return Completed{}, nil
		}
		if argv[0] == "nas-identity-sync" || argv[0] == "nas-managed-services-control" {
			next := results[0]
			results = results[1:]
			return next, nil
		}
		return Completed{}, nil
	}
	report, err := s.statusReport()
	mustOK(t, err)
	if string(report.Identity) != `{"error":"denied"}` || string(report.ManagedServices) != `{"error":"invalid JSON"}` {
		t.Fatalf("%s %s", report.Identity, report.ManagedServices)
	}
	if !report.RuntimeSecretsActive || !report.PoolPresent || string(report.SetupState) != `{"status":"complete"}` {
		t.Fatalf("%+v", report)
	}
}

func TestStatusReportAcceptsRuntimeAuthorityJSONAndIsFeatureFree(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		switch argv[0] {
		case "nas-identity-sync":
			return ok(`{"ok":true}`), nil
		case "nas-managed-services-control":
			return ok(`{"services":[]}`), nil
		}
		return Completed{}, nil
	}
	report, err := s.statusReport()
	mustOK(t, err)
	encoded, _ := json.Marshal(report)
	if strings.Contains(string(encoded), "features") || string(report.Identity) != `{"ok":true}` || string(report.ManagedServices) != `{"services":[]}` {
		t.Fatalf("%s", encoded)
	}
	if len(report.SetupState) != 0 || len(report.FirstStart) != 0 {
		t.Fatalf("absent documents are null: %s %s", report.SetupState, report.FirstStart)
	}
	mustOK(t, os.WriteFile(s.Cfg.JournalPath, []byte("{"), 0o600))
	report, err = s.statusReport()
	mustOK(t, err)
	if !strings.Contains(string(report.SetupJournal), `"status":"invalid"`) {
		t.Fatalf("%s", report.SetupJournal)
	}
}

func TestStatusReportSummarizesJournalWithoutVerifier(t *testing.T) {
	s, _, _ := newTestSetup(t)
	writeJSON(t, s.Cfg.JournalPath, journalDocument("manual-recovery-required", "storage", func(document map[string]any) {
		document["passwordVerifier"] = map[string]any{
			"algorithm": secret.VerifierAlgorithm, "salt": strings.Repeat("a", 32), "digest": strings.Repeat("b", 64),
		}
	}))
	report, err := s.statusReport()
	mustOK(t, err)
	journal := string(report.SetupJournal)
	for _, forbidden := range []string{"passwordVerifier", "salt", "digest", secret.VerifierAlgorithm} {
		if strings.Contains(journal, forbidden) {
			t.Fatalf("status exposed %q: %s", forbidden, journal)
		}
	}
	if !strings.Contains(journal, `"status":"manual-recovery-required"`) || !strings.Contains(journal, `"step":"storage"`) {
		t.Fatalf("status must retain the non-secret summary: %s", journal)
	}
}

func TestIdentityAndAccountReadinessFailClosed(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	for stdout, want := range map[string]bool{"{": false, `{"error":"bad"}`: false, `{"error":null}`: false, "[]": false, `{"ok":true}`: true} {
		runner.handler = func([]string, RunOpts, string) (Completed, error) { return ok(stdout), nil }
		if got := s.identityCommandReady([]string{"x"}); got != want {
			t.Errorf("%s: %v", stdout, got)
		}
	}
	desired := &planAccount{Username: mustUser(t, "alice"), Name: "Alice", Email: "a@x", Active: true, Groups: []Group{roleUser},
		Attributes: map[string]json.RawMessage{"x": json.RawMessage("1")}}
	plan := &accountPlan{Accounts: []*planAccount{desired}}
	exported := `{"username":"alice","name":"Alice","email":"a@x","active":true,"groups":["nas_users"],"attributes":{"x": 1,"y":2}}`
	runner.handler = func([]string, RunOpts, string) (Completed, error) { return ok(exported), nil }
	if !s.accountPlanReady(plan) {
		t.Fatal("matching accounts are ready")
	}
	for _, bad := range []string{
		strings.Replace(exported, `"a@x"`, `"wrong"`, 1), strings.Replace(exported, `"nas_users"`, `"nas_admin"`, 1),
		strings.Replace(exported, `"x": 1`, `"x": 2`, 1), strings.Replace(exported, `"active":true`, `"active":"yes"`, 1), "{", `{"groups":["bad group"]}`,
	} {
		runner.handler = func([]string, RunOpts, string) (Completed, error) { return ok(bad), nil }
		if s.accountPlanReady(plan) {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestExistingAccountSuccessMissingAndErrorShapes(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	serve := func(c Completed) {
		runner.handler = func([]string, RunOpts, string) (Completed, error) { return c, nil }
	}
	serve(ok(`{"username":"alice","name":"A","email":"e","active":true,"groups":[],"attributes":{}}`))
	account, err := s.existingAccount(mustUser(t, "alice"))
	mustOK(t, err)
	if account.Name != "A" {
		t.Fatalf("%+v", account)
	}
	for _, stdout := range []string{"[]", "{", `{"username":"alice","groups":["bad group"]}`} {
		serve(ok(stdout))
		_, err = s.existingAccount(mustUser(t, "alice"))
		mustErr(t, err, "invalid exported account")
	}
	serve(exit(1, "account does not exist"))
	if account, err = s.existingAccount(mustUser(t, "alice")); err != nil || account != nil {
		t.Fatalf("%v %v", account, err)
	}
	serve(exit(2, "denied"))
	_, err = s.existingAccount(mustUser(t, "alice"))
	mustErr(t, err, "Unable to inspect")
}

var _ = opjournal.SchemaVersion
