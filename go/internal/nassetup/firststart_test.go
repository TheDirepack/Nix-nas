package nassetup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setupkp"
)

const testConfig = `{"schemaVersion":2,"storage":{"createPool":false},"accounts":[]}`

// applianceRunner simulates the host well enough for a complete first start:
// every command succeeds, install copies files.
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
		case strings.Contains(line, "nas-identity-sync bootstrap-runtime-token"):
			return secretOutput("runtime-token-0123456789\noutpost-token-0123456789\n"), nil
		case strings.Contains(line, "nas-identity-sync retire-setup-application"):
			return ok(`{"absent":true,"slug":"nas-setup"}`), nil
		case strings.Contains(line, "nas-identity-sync apply-accounts"):
			return ok(`{"created":["nasadmin"]}`), nil
		case strings.Contains(line, "nas-identity-sync"):
			return ok(`{"ok":true}`), nil
		case argv[0] == "id":
			if hasInfix(argv, SetupAdministrator) {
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

type firstStartFixture struct {
	s       *Setup
	runner  *fakeRunner
	root    string
	args    FirstStartArgs
	secrets setupconfig.FirstStartSecrets
}

func newFirstStartFixture(t *testing.T) *firstStartFixture {
	t.Helper()
	s, runner, root := newTestSetup(t)
	applianceRunner(t, s, runner)
	configPath := filepath.Join(root, "first-start.json")
	mustOK(t, os.WriteFile(configPath, []byte(testConfig), 0o600))
	config, err := s.readConfigSource(configPath)
	mustOK(t, err)
	digest, err := s.configurationDigest(config)
	mustOK(t, err)
	mustOK(t, os.MkdirAll(filepath.Dir(s.Cfg.KeepassDatabase), 0o755))
	mustOK(t, os.WriteFile(s.Cfg.KeepassDatabase, []byte("kdbx"), 0o600))
	writeAuthentikAuthority(t, s, "AUTHENTIK_SECRET_KEY="+strings.Repeat("a", 128)+"\nAUTHENTIK_BOOTSTRAP_PASSWORD="+strings.Repeat("c", 48)+"\n", strings.Repeat("b", 64))
	mustOK(t, os.MkdirAll(filepath.Join(s.Cfg.ControlPlaneRoot, "postgresql"), 0o755))
	mustOK(t, os.MkdirAll(filepath.Join(s.Cfg.StorageRoot, "nas-control"), 0o755))
	mustOK(t, os.MkdirAll(filepath.Join(s.Cfg.LocalHomeRoot(), "nasadmin"), 0o755))
	mustOK(t, os.MkdirAll(filepath.Dir(s.Cfg.ManagedServicesDesired), 0o755))
	mustOK(t, os.WriteFile(s.Cfg.ManagedServicesDesired, []byte("services: {}\n"), 0o600))
	s.VerifyDatabase = func(*setupkp.Database, setupkp.Mode, secret.KeePassPassword, *secret.Secret, setupkp.DatasetEncryption) (setupkp.Result, error) {
		return setupkp.Result{Name: "existing"}, nil
	}
	secrets, err := setupconfig.ParseFirstStartSecrets([]byte(`{"keepass":"correct horse battery staple","administrator":{"username":"nasadmin","name":"NAS Administrator","email":"admin@example.test","password":"administrator-password"}}`))
	mustOK(t, err)
	args := FirstStartArgs{Config: configPath, CreateDatabase: true, ConfirmPlanDigest: digest,
		KeepassPassword: &secrets.KeePass, Administrator: &secrets.Administrator}
	return &firstStartFixture{s, runner, root, args, secrets}
}

// refreshSecrets rebuilds the secret inputs: a run wipes the ones it was given.
func (f *firstStartFixture) refreshSecrets(t *testing.T) {
	t.Helper()
	secrets, err := setupconfig.ParseFirstStartSecrets([]byte(`{"keepass":"correct horse battery staple","administrator":{"username":"nasadmin","name":"NAS Administrator","email":"admin@example.test","password":"administrator-password"}}`))
	mustOK(t, err)
	f.secrets = secrets
	f.args.KeepassPassword, f.args.Administrator = &f.secrets.KeePass, &f.secrets.Administrator
}

func TestFirstStartRunsEveryPhaseInOrderAndPublishesCompletion(t *testing.T) {
	f := newFirstStartFixture(t)
	run := f.runner.handler
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if argv[0] == "nas-storage" && argv[1] == "mount-check" {
			return exit(1, "worker still sees the underlying mount"), nil
		}
		return run(argv, opts, input)
	}
	report, err := f.s.FirstStart(f.args)
	mustOK(t, err)
	if !f.s.verificationReady() {
		t.Fatal("verification must check the mount outside the worker namespace")
	}
	if report.Status != "complete" || report.LocalAdministrator.Username.String() != "nasadmin" || report.Database.Result != "existing" {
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
		"bootstrap-authority-retirement", "first-login-retirement", "share-directories",
		"verification", "final-state"}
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

func TestFirstStartRecoversCompletionWithoutReplayingProvisioning(t *testing.T) {
	for _, boundary := range []string{"before-state", "after-final-state", "after-journal-complete"} {
		t.Run(boundary, func(t *testing.T) {
			f := newFirstStartFixture(t)
			original, err := f.s.FirstStart(f.args)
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
				result, err := f.s.FirstStart(f.args)
				mustOK(t, err)
				if result.CompletedAt != original.CompletedAt || result.Status != "complete" {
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
			if status := readJSON(t, f.s.Cfg.FirstStartStatusPath); status["provisioningComplete"] != true {
				t.Fatalf("completion status = %v", status)
			}
		})
	}
}

func TestFirstStartCanRetryActivationAfterProvisioningIsComplete(t *testing.T) {
	f := newFirstStartFixture(t)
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
	if _, err := f.s.FirstStart(f.args); !errors.Is(err, activationErr) {
		t.Fatalf("first start error = %v, want activation failure", err)
	}
	if status := readJSON(t, f.s.Cfg.FirstStartStatusPath); status["provisioningComplete"] != true ||
		!strings.Contains(fmt.Sprint(status["message"]), "activation could not be confirmed") {
		t.Fatalf("activation was reported as confirmed: %v", status)
	}
	f.runner.handler, f.runner.calls = fixture, nil
	_, err := f.s.FirstStart(f.args)
	mustOK(t, err)
	if f.runner.findLine("nas-secrets init") != nil {
		t.Fatal("retry replayed provisioning")
	}
	if status := readJSON(t, f.s.Cfg.FirstStartStatusPath); strings.Contains(fmt.Sprint(status["message"]), "could not be confirmed") {
		t.Fatalf("activation was not reported: %v", status)
	}
}

func TestFirstStartRejectsAStalePlanDigest(t *testing.T) {
	f := newFirstStartFixture(t)
	f.args.ConfirmPlanDigest, _ = NewPlanDigest(strings.Repeat("0", 64))
	_, err := f.s.FirstStart(f.args)
	mustErr(t, err, "no longer matches")
	if f.runner.findLine("nas-secrets") != nil {
		t.Fatal("no secret work may start for a stale plan")
	}
}

func TestFirstStartRefusesUnsupportedEncryptionAndMissingAdministrator(t *testing.T) {
	f := newFirstStartFixture(t)
	f.args.EncryptStorage = true
	f.s.Cfg.StorageBackend = "unknown"
	_, err := f.s.FirstStart(f.args)
	mustErr(t, err, "cannot encrypt a pool of the file system")
	f = newFirstStartFixture(t)
	f.args.Administrator = nil
	_, err = f.s.FirstStart(f.args)
	mustErr(t, err, "administrator details are missing")
}

func TestFirstStartStopsForManualRecoveryAndResumeKeepsCompletedPhases(t *testing.T) {
	f := newFirstStartFixture(t)
	base := f.runner.handler
	failing := true
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if failing && strings.Contains(strings.Join(argv, " "), "nas-identity-sync bootstrap-runtime-token") {
			return exit(1, "authentik unavailable"), nil
		}
		return base(argv, opts, input)
	}
	_, err := f.s.FirstStart(f.args)
	mustErr(t, err, "authentik unavailable")
	journal := readJSON(t, f.s.Cfg.JournalPath)
	if journal["status"] != "failed" || journal["currentStep"] != "identity-runtime-token" {
		t.Fatalf("%v %v", journal["status"], journal["currentStep"])
	}
	failing = false
	f.runner.calls = nil
	f.refreshSecrets(t)
	report, err := f.s.FirstStart(f.args)
	mustOK(t, err)
	if report.Status != "complete" {
		t.Fatalf("%+v", report)
	}
	if f.runner.findLine("nas-secrets init") != nil {
		t.Fatal("a completed phase must not rerun on resume")
	}
}

func TestResumeWithDifferentPasswordsIsRefusedWithoutSuggestingDeletion(t *testing.T) {
	f := newFirstStartFixture(t)
	base := f.runner.handler
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if strings.Contains(strings.Join(argv, " "), "nas-identity-sync bootstrap-runtime-token") {
			return exit(1, "stop here"), nil
		}
		return base(argv, opts, input)
	}
	_, err := f.s.FirstStart(f.args)
	mustErr(t, err, "stop here")
	other, err := setupconfig.ParseFirstStartSecrets([]byte(`{"keepass":"another strong passphrase","administrator":{"username":"nasadmin","name":"NAS Administrator","email":"admin@example.test","password":"administrator-password"}}`))
	mustOK(t, err)
	f.args.KeepassPassword, f.args.Administrator = &other.KeePass, &other.Administrator
	_, err = f.s.FirstStart(f.args)
	mustErr(t, err, "different passwords")
	if strings.Contains(err.Error(), "clear") || strings.Contains(err.Error(), "delete") {
		t.Fatalf("%v", err)
	}
}

// An earlier release accepted a password with few different characters, and the
// journal of a run that it began accepts no other one.
func TestResumeTakesThePasswordThatTheRunBeganWith(t *testing.T) {
	const repetitive = `{"keepass":"correct horse battery staple","administrator":{"username":"nasadmin","name":"NAS Administrator","email":"admin@example.test","password":"abababababab"}}`
	f := newFirstStartFixture(t)
	submit := func() {
		secrets, err := setupconfig.ParseFirstStartSecrets([]byte(repetitive))
		mustOK(t, err)
		f.secrets = secrets
		f.args.KeepassPassword, f.args.Administrator = &f.secrets.KeePass, &f.secrets.Administrator
	}
	base := f.runner.handler
	interrupted := true
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if interrupted && strings.Contains(strings.Join(argv, " "), "nas-identity-sync bootstrap-runtime-token") {
			return exit(1, "power lost"), nil
		}
		return base(argv, opts, input)
	}

	submit()
	_, err := f.s.FirstStart(f.args)
	mustErr(t, err, "at least 6 different characters")
	if _, err := os.Stat(f.s.Cfg.JournalPath); !errors.Is(err, os.ErrNotExist) || f.runner.findLine("nas-secrets") != nil {
		t.Fatalf("a refused fresh run must leave nothing behind: %v", err)
	}

	submit()
	f.secrets.Administrator.VariedPassword = true // the earlier release had no floor
	_, err = f.s.FirstStart(f.args)
	mustErr(t, err, "power lost")

	interrupted = false
	submit()
	report, err := f.s.FirstStart(f.args)
	mustOK(t, err)
	if report.Status != "complete" {
		t.Fatalf("%+v", report)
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
	_, err = passwordVerifier(&accountPlan{Accounts: []*planAccount{{Username: mustUser(t, "bob")}}}, keepass)
	mustErr(t, err, "needs an account password")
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

func TestFingerprintBindsTheChoicesButNotTheConfirmations(t *testing.T) {
	args := FirstStartArgs{CreateDatabase: true}
	base, err := setupFingerprint(mustDigest("a"), args)
	mustOK(t, err)
	for name, change := range map[string]func(*FirstStartArgs){
		"encryption": func(a *FirstStartArgs) { a.EncryptStorage = true },
		"database":   func(a *FirstStartArgs) { a.CreateDatabase = false },
	} {
		changed := args
		change(&changed)
		if got, _ := setupFingerprint(mustDigest("a"), changed); got == base {
			t.Errorf("%s must change the fingerprint", name)
		}
	}
	if got, _ := setupFingerprint(mustDigest("b"), args); got == base {
		t.Error("the configuration must change the fingerprint")
	}
	args.AllowDestructiveStorage, args.ConfirmStorageDevice = true, []string{"/dev/a"}
	if got, _ := setupFingerprint(mustDigest("a"), args); got != base {
		t.Error("a confirmation is given again on every attempt")
	}
}

func TestSetupStateMatchesIgnoresOnlyTimestamps(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	applianceRunner(t, s, runner)
	report := setupReport{SchemaVersion: 2, Status: "complete", PlanDigest: mustDigest("a"), CompletedAt: 1, DurationSeconds: 2,
		Storage:            storageResult{Pool: testPool, Dataset: testDataset},
		LocalAdministrator: adminReport{Username: mustUser(t, "nasadmin")},
		IdentityBootstrap:  json.RawMessage(`{"ok":true}`), ShareDirectories: []string{}}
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
	other.ShareDirectories = []string{"/tank/shares/users/other"}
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
	staged, err := filepath.Glob(filepath.Join(filepath.Dir(s.Cfg.StatePath), ".first-start-state-*"))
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

func TestFirstStartLeavesApplicationStartToTheProtectedTarget(t *testing.T) {
	// The protected target wants the V2 reconcile, which is the only start
	// authority for expected units; first start keeps no application list of its
	// own, so a reviewed "off" application is never overridden.
	f := newFirstStartFixture(t)
	report, err := f.s.FirstStart(f.args)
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
		case "nas-authentik-bootstrap-secrets.service", "nas-control-plane-prepare.service",
			"nas-protected-services.target":
		default:
			applications = append(applications, call.line())
		}
	}
	if len(applications) != 0 {
		t.Fatalf("first start started applications itself: %v", applications)
	}
}
