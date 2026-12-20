package nassetup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setupkp"
)

const testConfig = `{"schemaVersion":2,"storage":{"createPool":false},"accounts":[],"services":{"syncthing":"on-demand"},"runPreflight":true}`

var testServiceStatus = `{"ok":true,"schemaVersion":3,"services":[
 {"id":"syncthing","available":true,"allowedModes":["off","on-demand","always"],"requestedMode":"on-demand"},
 {"id":"copyparty","available":true,"allowedModes":["off","always"],"requestedMode":"always"}]}`

// applianceRunner simulates the host well enough for a complete first run:
// every command succeeds, install copies files, and the catalog answers.
func applianceRunner(t *testing.T, s *Setup, runner *fakeRunner) {
	t.Helper()
	runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		line := strings.Join(argv, " ")
		switch {
		case argv[0] == "install" && len(argv) > 2 && argv[1] == "-d":
			mustOK(t, os.MkdirAll(argv[len(argv)-1], 0o750))
		case argv[0] == "install" && len(argv) > 2 && argv[1] == "-m":
			src, dst := argv[len(argv)-2], argv[len(argv)-1]
			if strings.HasPrefix(src, "/dev/") {
				return Completed{}, nil
			}
			data, err := os.ReadFile(src)
			mustOK(t, err)
			mustOK(t, os.MkdirAll(filepath.Dir(dst), 0o755))
			mustOK(t, os.WriteFile(dst, data, 0o640))
		case strings.HasSuffix(line, "-- nas-setup-storage"):
			return ok(`{"createdPool":false,"createdDataset":false}`), nil
		case strings.Contains(line, "nas-managed-services-control status"):
			return ok(testServiceStatus), nil
		case strings.Contains(line, "nas-identity-sync bootstrap-runtime-token"):
			return secretOutput("runtime-token-0123456789\noutpost-token-0123456789\n"), nil
		case strings.Contains(line, "nas-identity-sync retire-setup-application"):
			return ok(`{"absent":true,"slug":"nas-setup"}`), nil
		case strings.Contains(line, "nas-identity-sync apply-accounts"):
			return ok(`{"created":["nasadmin"]}`), nil
		case strings.Contains(line, "nas-identity-sync"):
			return ok(`{"ok":true}`), nil
		case argv[0] == "id":
			if hasInfix(argv, BootstrapAdminUser) {
				return Completed{ReturnCode: 1}, nil
			}
			return Completed{ReturnCode: 1}, nil
		case argv[0] == "systemctl" && argv[1] == "cat":
			return Completed{ReturnCode: 4}, nil
		case argv[0] == "systemctl" && argv[1] == "show":
			return ok(""), nil
		}
		return Completed{}, nil
	}
}

type firstRunFixture struct {
	s       *Setup
	runner  *fakeRunner
	root    string
	args    FirstRunArgs
	secrets setupconfig.FirstStartSecrets
}

func newFirstRunFixture(t *testing.T) *firstRunFixture {
	t.Helper()
	s, runner, root := newTestSetup(t)
	s.Cfg.AllowRoot = true
	applianceRunner(t, s, runner)
	configPath := filepath.Join(root, "first-run.json")
	mustOK(t, os.WriteFile(configPath, []byte(testConfig), 0o600))
	config, err := s.readConfigSource(configPath)
	mustOK(t, err)
	digest, err := s.setupPlanDigest(config)
	mustOK(t, err)
	mustOK(t, os.MkdirAll(filepath.Dir(s.Cfg.KeepassDatabase), 0o755))
	mustOK(t, os.WriteFile(s.Cfg.KeepassDatabase, []byte("kdbx"), 0o600))
	writeAuthentikAuthority(t, s, "AUTHENTIK_SECRET_KEY="+strings.Repeat("a", 128)+"\nAUTHENTIK_BOOTSTRAP_PASSWORD="+strings.Repeat("c", 48)+"\n", strings.Repeat("b", 64))
	mustOK(t, os.MkdirAll(filepath.Join(s.Cfg.BootstrapRuntimeRoot, "postgresql"), 0o755))
	mustOK(t, os.MkdirAll(filepath.Join(s.Cfg.ZFSRoot, "nas-control"), 0o755))
	mustOK(t, os.MkdirAll(filepath.Join(s.Cfg.LocalHomeRoot(), "nasadmin"), 0o755))
	mustOK(t, os.MkdirAll(filepath.Dir(s.Cfg.ManagedServicesDesired), 0o755))
	mustOK(t, os.WriteFile(s.Cfg.ManagedServicesDesired, []byte("services: {}\n"), 0o600))
	s.VerifyDatabase = func(*setupkp.Database, setupkp.Mode, secret.KeePassPassword, *secret.Secret, setupkp.DatasetEncryption) (setupkp.Result, error) {
		return setupkp.Result{Name: "existing"}, nil
	}
	secrets, err := setupconfig.ParseFirstStartSecrets([]byte(`{"keepass":"correct horse battery staple","administrator":{"username":"nasadmin","name":"NAS Administrator","email":"admin@example.test","password":"administrator-password"}}`))
	mustOK(t, err)
	args := FirstRunArgs{Config: configPath, CreateDatabase: true, ConfirmPlanDigest: digest,
		KeepassPassword: &secrets.KeePass, Administrator: &secrets.Administrator}
	return &firstRunFixture{s, runner, root, args, secrets}
}

// refreshSecrets rebuilds the secret inputs: a run wipes the ones it was given.
func (f *firstRunFixture) refreshSecrets(t *testing.T) {
	t.Helper()
	secrets, err := setupconfig.ParseFirstStartSecrets([]byte(`{"keepass":"correct horse battery staple","administrator":{"username":"nasadmin","name":"NAS Administrator","email":"admin@example.test","password":"administrator-password"}}`))
	mustOK(t, err)
	f.secrets = secrets
	f.args.KeepassPassword, f.args.Administrator = &f.secrets.KeePass, &f.secrets.Administrator
}

func TestFirstRunRunsEveryPhaseInOrderAndPublishesCompletion(t *testing.T) {
	f := newFirstRunFixture(t)
	report, err := f.s.FirstRun(f.args)
	mustOK(t, err)
	if report.Status != "complete" || !report.Preflight || report.LocalAdministrator.Username.String() != "nasadmin" || report.Database.Result != "existing" {
		t.Fatalf("%+v", report)
	}
	journal := readJSON(t, f.s.Cfg.JournalPath)
	if journal["status"] != "complete" || journal["passwordVerifier"] != nil {
		t.Fatalf("journal %v", journal["status"])
	}
	steps := journal["steps"].(map[string]any)
	order := []string{"keepass-database", "bootstrap-authentik-authority", "secret-initialization", "storage", "storage-runtime-preparation",
		"local-administrator", "identity-database-regeneration", "permanent-authentik-authority", "protected-service-activation",
		"identity-bootstrap", "identity-runtime-token", "identity-accounts", "setup-application-retirement",
		"bootstrap-authority-retirement", "bootstrap-linux-retirement", "share-directories", "managed-services-policy",
		"verification", "preflight", "final-state"}
	var started []float64
	for _, step := range order {
		record, ok := steps[step].(map[string]any)
		if !ok || record["status"] != "complete" {
			t.Fatalf("%s: %v", step, record)
		}
		started = append(started, record["startedAt"].(float64))
	}
	if len(steps) != len(order) {
		t.Fatalf("unexpected steps %v", steps)
	}
	lines := f.runner.lines()
	keepass := index(lines, "nas-secrets init")
	storage := index(lines, "-- nas-setup-storage")
	regen := index(lines, "systemctl stop nas-identity-sync.service")
	if !(keepass >= 0 && keepass < storage && storage < regen) {
		t.Fatalf("KeePass, storage, then identity regeneration: %d %d %d", keepass, storage, regen)
	}
	if retirement, authority := index(lines, "retire-setup-application"), index(lines, "retire-bootstrap nasadmin"); !(retirement >= 0 && retirement < authority) {
		t.Fatalf("the setup application is retired before the bootstrap authority: %d %d", retirement, authority)
	}
	state := readJSON(t, f.s.Cfg.StatePath)
	if state["status"] != "complete" || state["planDigest"] != f.args.ConfirmPlanDigest.String() {
		t.Fatalf("state %v", state)
	}
	if published := readJSON(t, f.s.Cfg.FirstStartStatusPath); published["status"] != "complete" || published["message"] != "Initial appliance setup is complete." {
		t.Fatalf("published %v", published)
	}
	for _, call := range f.runner.calls {
		for _, secretValue := range []string{"correct horse battery staple", "administrator-password"} {
			if strings.Contains(call.line(), secretValue) {
				t.Fatalf("a secret reached argv: %s", call.line())
			}
		}
	}
	if raw, _ := os.ReadFile(f.s.Cfg.JournalPath); strings.Contains(string(raw), "administrator-password") || strings.Contains(string(raw), "correct horse") {
		t.Fatal("a secret reached the journal")
	}
	_ = started
}

func TestFirstRunSkippingPreflightCompletesUnverified(t *testing.T) {
	f := newFirstRunFixture(t)
	f.args.SkipPreflight = true
	report, err := f.s.FirstRun(f.args)
	mustOK(t, err)
	if report.Status != "complete-unverified" || report.Preflight || f.runner.find("nas-preflight") != nil {
		t.Fatalf("%+v", report)
	}
}

func TestFirstRunRecoversCompletionWithoutReplayingProvisioning(t *testing.T) {
	for _, boundary := range []string{"before-state", "after-final-state", "after-journal-complete"} {
		t.Run(boundary, func(t *testing.T) {
			f := newFirstRunFixture(t)
			f.args.SkipPreflight = true
			original, err := f.s.FirstRun(f.args)
			mustOK(t, err)
			journal := readJSON(t, f.s.Cfg.JournalPath)
			switch boundary {
			case "before-state":
				journal["pendingCompletion"], journal["status"] = journal["result"], "running"
				delete(journal["steps"].(map[string]any), "final-state")
				delete(journal, "result")
			case "after-final-state":
				journal["status"] = "running"
				delete(journal, "result")
			}
			writeJSON(t, f.s.Cfg.JournalPath, journal)
			mustOK(t, os.Remove(f.s.Cfg.StatePath))
			mustOK(t, os.Remove(f.s.Cfg.FirstStartStatusPath))
			f.runner.calls = nil
			for range 2 {
				result, err := f.s.FirstRun(f.args)
				mustOK(t, err)
				if result.CompletedAt != original.CompletedAt || result.Status != "complete-unverified" {
					t.Fatalf("recovery produced a different completion: %+v", result)
				}
			}
			if got := readJSON(t, f.s.Cfg.JournalPath); got["status"] != "complete" || got["pendingCompletion"] != nil {
				t.Fatalf("completion journal not finalized: %v", got["status"])
			}
			if f.runner.findLine("nas-secrets init") != nil || f.runner.findLine("-- nas-setup-storage") != nil ||
				f.runner.findLine("nas-identity-sync apply-accounts") != nil {
				t.Fatal("recovery replayed provisioning")
			}
			if status := readJSON(t, f.s.Cfg.FirstStartStatusPath); status["provisioningComplete"] != true ||
				status["verification"] != "preflight-skipped" || status["protectedServicesActive"] != true {
				t.Fatalf("completion status = %v", status)
			}
		})
	}
}

func TestFirstRunCanRetryActivationAfterProvisioningIsComplete(t *testing.T) {
	f := newFirstRunFixture(t)
	activationErr := errors.New("simulated failure starting protected target")
	fixture := f.runner.handler
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if strings.Join(argv, " ") == "systemctl start nas-protected-services.target" {
			if raw, err := os.ReadFile(f.s.Cfg.JournalPath); err == nil && strings.Contains(string(raw), `"currentStep": null`) {
				return Completed{}, activationErr
			}
		}
		return fixture(argv, opts, input)
	}
	if _, err := f.s.FirstRun(f.args); !errors.Is(err, activationErr) {
		t.Fatalf("first run error = %v, want activation failure", err)
	}
	if status := readJSON(t, f.s.Cfg.FirstStartStatusPath); status["provisioningComplete"] != true ||
		status["verification"] != "preflight-passed" || status["protectedServicesActive"] != nil {
		t.Fatalf("activation was reported as confirmed: %v", status)
	}
	f.runner.handler, f.runner.calls = fixture, nil
	_, err := f.s.FirstRun(f.args)
	mustOK(t, err)
	if f.runner.findLine("nas-secrets init") != nil {
		t.Fatal("retry replayed provisioning")
	}
	if status := readJSON(t, f.s.Cfg.FirstStartStatusPath); status["protectedServicesActive"] != true {
		t.Fatalf("activation was not reported: %v", status)
	}
}

func TestFirstRunRejectsAStalePlanDigest(t *testing.T) {
	f := newFirstRunFixture(t)
	f.args.ConfirmPlanDigest, _ = NewPlanDigest(strings.Repeat("0", 64))
	_, err := f.s.FirstRun(f.args)
	mustErr(t, err, "no longer matches")
	if f.runner.findLine("nas-secrets") != nil {
		t.Fatal("no secret work may start for a stale plan")
	}
}

func TestFirstRunRefusesUnsupportedEncryptionAndMissingAdministrator(t *testing.T) {
	f := newFirstRunFixture(t)
	f.args.EncryptStorage = true
	_, err := f.s.FirstRun(f.args)
	mustErr(t, err, "does not include KeePassXC-backed ZFS encryption")
	f = newFirstRunFixture(t)
	f.args.Administrator = nil
	_, err = f.s.FirstRun(f.args)
	mustErr(t, err, "administrator details are missing")
}

func TestFirstRunStopsForManualRecoveryAndResumeKeepsCompletedPhases(t *testing.T) {
	f := newFirstRunFixture(t)
	base := f.runner.handler
	failing := true
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if failing && strings.Contains(strings.Join(argv, " "), "nas-identity-sync bootstrap-runtime-token") {
			return exit(1, "authentik unavailable"), nil
		}
		return base(argv, opts, input)
	}
	_, err := f.s.FirstRun(f.args)
	mustErr(t, err, "authentik unavailable")
	journal := readJSON(t, f.s.Cfg.JournalPath)
	if journal["status"] != "failed" || journal["currentStep"] != "identity-runtime-token" {
		t.Fatalf("%v %v", journal["status"], journal["currentStep"])
	}
	failing = false
	f.runner.calls = nil
	f.refreshSecrets(t)
	report, err := f.s.FirstRun(f.args)
	mustOK(t, err)
	if report.Status != "complete" {
		t.Fatalf("%+v", report)
	}
	if f.runner.findLine("nas-secrets init") != nil {
		t.Fatal("a completed phase must not rerun on resume")
	}
}

func TestResumeWithDifferentPasswordsIsRefusedWithoutSuggestingDeletion(t *testing.T) {
	f := newFirstRunFixture(t)
	base := f.runner.handler
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if strings.Contains(strings.Join(argv, " "), "nas-identity-sync bootstrap-runtime-token") {
			return exit(1, "stop here"), nil
		}
		return base(argv, opts, input)
	}
	_, err := f.s.FirstRun(f.args)
	mustErr(t, err, "stop here")
	other, err := setupconfig.ParseFirstStartSecrets([]byte(`{"keepass":"another strong passphrase","administrator":{"username":"nasadmin","name":"NAS Administrator","email":"admin@example.test","password":"administrator-password"}}`))
	mustOK(t, err)
	f.args.KeepassPassword, f.args.Administrator = &other.KeePass, &other.Administrator
	_, err = f.s.FirstRun(f.args)
	mustErr(t, err, "different passwords")
	if strings.Contains(err.Error(), "clear") || strings.Contains(err.Error(), "delete") {
		t.Fatalf("%v", err)
	}
}

func TestPasswordVerifierIsSaltedAndBoundToTheInputs(t *testing.T) {
	pw := func(value string) *secret.Secret { s := newSecret(value); return &s }
	plan := &accountPlan{Accounts: []*planAccount{
		{Username: mustUser(t, "nasadmin"), Password: pw("administrator-password")},
		{Username: mustUser(t, "bob")},
	}}
	keepass := keepassPassword(t, "keepass database passphrase")
	first, err := passwordVerifier(plan, keepass)
	mustOK(t, err)
	second, err := passwordVerifier(plan, keepass)
	mustOK(t, err)
	if first.Salt == second.Salt || first.Digest == second.Digest || first.Algorithm != secret.VerifierAlgorithm {
		t.Fatalf("%+v %+v", first, second)
	}
	check := func(v secret.Verifier, plan *accountPlan, keepass secret.KeePassPassword) bool {
		matched, err := verifierMatches(v, plan, keepass)
		mustOK(t, err)
		return matched
	}
	if !check(first, plan, keepass) || check(first, plan, keepassPassword(t, "another passphrase!!")) {
		t.Fatal("the KeePass password is bound")
	}
	changed := &accountPlan{Accounts: []*planAccount{{Username: mustUser(t, "nasadmin"), Password: pw("different-admin-pw")}}}
	if check(first, changed, keepass) {
		t.Fatal("the account passwords are bound")
	}
	for _, broken := range []secret.Verifier{{}, {Algorithm: first.Algorithm, Salt: "zz", Digest: first.Digest}, {Algorithm: "sha256", Salt: first.Salt, Digest: first.Digest}} {
		if check(broken, plan, keepass) {
			t.Fatalf("%+v matched", broken)
		}
	}
}

func TestFingerprintCarriesNoPasswordMaterialAndTracksExecutionControls(t *testing.T) {
	s, _, _ := newTestSetup(t)
	config, err := setupconfig.ParseConfig(testConfig)
	mustOK(t, err)
	args := FirstRunArgs{CreateDatabase: true}
	base, err := s.setupFingerprint(config, args)
	mustOK(t, err)
	again, _ := s.setupFingerprint(config, args)
	if base != again {
		t.Fatal("the fingerprint is deterministic")
	}
	for name, change := range map[string]func(*FirstRunArgs){
		"skip preflight": func(a *FirstRunArgs) { a.SkipPreflight = true },
		"destructive":    func(a *FirstRunArgs) { a.AllowDestructiveStorage = true },
		"encryption":     func(a *FirstRunArgs) { a.EncryptStorage = true },
		"database":       func(a *FirstRunArgs) { a.CreateDatabase = false },
		"devices":        func(a *FirstRunArgs) { a.ConfirmStorageDevice = []string{"/dev/a"} },
	} {
		changed := args
		change(&changed)
		if got, _ := s.setupFingerprint(config, changed); got == base {
			t.Errorf("%s must change the fingerprint", name)
		}
	}
}

func TestVerifiedStorageRetryReconcilesOnlyAHealthyMatchingJournal(t *testing.T) {
	storage := setupconfig.Storage{CreatePool: true, Devices: []string{"/dev/vdb"}, Topology: "single", Ashift: 12, WipeDevices: true}
	s, _, _ := newTestSetup(t)
	writeJSON(t, s.Cfg.JournalPath, journalDocument("manual-recovery-required", "storage", func(d map[string]any) { d["fingerprint"] = "legacy-fingerprint" }))
	got, err := s.reconcileVerifiedStorageRetry([]string{"current-fingerprint", "legacy-fingerprint"}, storage, false)
	mustOK(t, err)
	if got != "current-fingerprint" {
		t.Fatalf("%q", got)
	}
	journal := readJSON(t, s.Cfg.JournalPath)
	record := journal["steps"].(map[string]any)["storage"].(map[string]any)
	result := record["result"].(map[string]any)
	if journal["status"] != "reconciled" || journal["fingerprint"] != "current-fingerprint" || record["status"] != "complete" ||
		result["recoveredAfterVerification"] != true || result["createdPool"] != true || result["createdDataset"] != true {
		t.Fatalf("%v", journal)
	}
	s, runner, _ := newTestSetup(t)
	runner.handler = func([]string, RunOpts, string) (Completed, error) { return Completed{ReturnCode: 1}, nil }
	got, err = s.reconcileVerifiedStorageRetry([]string{"fingerprint"}, storage, false)
	mustOK(t, err)
	if got != "" {
		t.Fatal("unhealthy storage reconciles nothing")
	}
}

func TestVerifiedStorageRetryMigratesConfirmationAfterALaterFailure(t *testing.T) {
	s, _, _ := newTestSetup(t)
	document := journalDocument("failed", "identity-bootstrap", func(d map[string]any) {
		d["fingerprint"] = "legacy"
		d["steps"] = map[string]any{
			"storage":            map[string]any{"status": "complete", "result": map[string]any{"createdPool": true}},
			"identity-bootstrap": map[string]any{"status": "failed"},
		}
	})
	writeJSON(t, s.Cfg.JournalPath, document)
	got, err := s.reconcileVerifiedStorageRetry([]string{"current", "legacy"}, setupconfig.Storage{}, false)
	mustOK(t, err)
	if got != "current" || readJSON(t, s.Cfg.JournalPath)["fingerprint"] != "current" {
		t.Fatalf("%q", got)
	}
}

func TestVerifiedStorageRetryRejectsAChangedTransaction(t *testing.T) {
	s, _, _ := newTestSetup(t)
	writeJSON(t, s.Cfg.JournalPath, journalDocument("manual-recovery-required", "storage", func(d map[string]any) { d["fingerprint"] = "different" }))
	_, err := s.reconcileVerifiedStorageRetry([]string{"current", "legacy"}, setupconfig.Storage{CreatePool: true}, false)
	mustErr(t, err, "different first-run-v2")
	if readJSON(t, s.Cfg.JournalPath)["status"] != "manual-recovery-required" {
		t.Fatal("the journal must not change")
	}
}

func TestSetupStateMatchesIgnoresOnlyTimestamps(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	applianceRunner(t, s, runner)
	report := setupReport{SchemaVersion: 2, Status: "complete", PlanDigest: mustDigest("a"), CompletedAt: 1, DurationSeconds: 2,
		Storage:            storageResult{Pool: testPool, Dataset: testDataset},
		LocalAdministrator: adminReport{Username: mustUser(t, "nasadmin")},
		IdentityBootstrap:  json.RawMessage(`{"ok":true}`), Services: map[string]string{"demo": "always"}, ShareDirectories: []string{}}
	if s.setupStateMatches(report) {
		t.Fatal("an absent state matches nothing")
	}
	mustOK(t, s.writeState(report))
	later := report
	later.CompletedAt, later.DurationSeconds = 99, 99
	if !s.setupStateMatches(later) {
		t.Fatal("timestamps are volatile")
	}
	other := report
	other.Services = map[string]string{"demo": "off"}
	if s.setupStateMatches(other) {
		t.Fatal("stable fields must match")
	}
	mustOK(t, os.WriteFile(s.Cfg.StatePath, []byte(`{"status":"complete","surprise":1}`), 0o600))
	if s.setupStateMatches(report) {
		t.Fatal("an unknown field in the state is rejected")
	}
}

func TestFailedSetupStateWriteLeavesExistingReportIntact(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	applianceRunner(t, s, runner)
	original := completedReport("a")
	mustOK(t, s.writeState(original))
	fixture := runner.handler
	failed := errors.New("injected install failure after a partial copy")
	runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if len(argv) > 2 && argv[0] == "install" && argv[1] == "-m" {
			mustOK(t, os.WriteFile(argv[len(argv)-1], []byte("partial"), 0o600))
			return Completed{}, failed
		}
		return fixture(argv, opts, input)
	}
	if err := s.writeState(completedReport("b")); !errors.Is(err, failed) {
		t.Fatalf("writeState error = %v, want install failure", err)
	}
	if !s.setupStateMatches(original) {
		t.Fatal("a partial copy changed the prior completion report")
	}
	staged, err := filepath.Glob(filepath.Join(filepath.Dir(s.Cfg.StatePath), ".first-run-state-*"))
	if err != nil || len(staged) != 0 {
		t.Fatalf("staged setup state left behind: %v, %v", staged, err)
	}
}

func mustDigest(char string) PlanDigest {
	digest, err := NewPlanDigest(strings.Repeat(char, 64))
	if err != nil {
		panic(err)
	}
	return digest
}

func TestFirstRunLeavesApplicationStartToTheProtectedTarget(t *testing.T) {
	// The protected target wants the V2 reconcile, which is the only start
	// authority for expected units; first run keeps no application list of its
	// own, so a reviewed "off" application is never overridden.
	f := newFirstRunFixture(t)
	report, err := f.s.FirstRun(f.args)
	mustOK(t, err)
	if report.Status != "complete" {
		t.Fatalf("%+v", report)
	}
	var applications []string
	for _, call := range f.runner.calls {
		if !hasPrefix(call.argv, []string{"systemctl", "start"}) {
			continue
		}
		// The setup bootstrap and the protected target are the appliance's own
		// units; no application, notifier or readiness gate is started here.
		switch call.argv[2] {
		case "nas-bootstrap-authentik-secrets.service", "nas-bootstrap-runtime-select.service",
			"nas-protected-services.target":
		default:
			applications = append(applications, call.line())
		}
	}
	if len(applications) != 0 {
		t.Fatalf("first run started applications itself: %v", applications)
	}
}
