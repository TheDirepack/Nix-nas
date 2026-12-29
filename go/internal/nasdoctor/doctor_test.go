package nasdoctor

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nasstate"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/osupdate"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

func fixture(t *testing.T) (*Doctor, string) {
	t.Helper()
	root := t.TempDir()
	cfg := Config{
		StorageBackend: storageplanrule.ZFS, StorageRecord: filepath.Join(root, "layout.json"),
		VersionFile: filepath.Join(root, "VERSION"), SetupState: filepath.Join(root, "setup-state.json"),
		SetupJournal: filepath.Join(root, "setup-journal.json"), FirstStart: filepath.Join(root, "first-start.json"),
		ManagedSpec: filepath.Join(root, "services.yaml"), ManagedSchema: filepath.Join(root, "schema.json"),
		Platform: filepath.Join(root, "platform.json"), PlatformFallback: filepath.Join(root, "platform-fallback.json"),
		Ready: filepath.Join(root, "ready"), TokenWarning: filepath.Join(root, "token-warning"),
		Database: filepath.Join(root, "NAS.kdbx"), DatabaseCopy: filepath.Join(root, "database-copy.json"),
		Update:    osupdate.Paths{Journal: filepath.Join(root, "update-journal.json")},
		Effective: filepath.Join(root, "effective.json"), OperationGroup: "nas-operations", CompilerPath: "/nonexistent/nas-v2",
	}
	d := New(cfg)
	d.operationState = func() (oplock.State, error) { return oplock.State{}, nil }
	d.operationRoot = func() string { return filepath.Join(root, "operations") }
	d.backup = func() backupstatus.Status {
		return backupstatus.Status{Rows: []backupstatus.Row{{ID: "last-backup", State: "ok"}}}
	}
	d.freePercent = func(string) (uint64, error) { return 50, nil }
	return d, root
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func copyDatabase(t *testing.T, d *Doctor) {
	t.Helper()
	write(t, d.cfg.Database, "encrypted")
	if err := backupstatus.RecordDatabaseCopy(d.cfg.DatabaseCopy, []byte("encrypted"), time.Now()); err != nil {
		t.Fatal(err)
	}
}

func compiler(stdout string, code int, stderr string) func([]string, time.Duration) (nascommon.CommandResult, error) {
	return func([]string, time.Duration) (nascommon.CommandResult, error) {
		return nascommon.CommandResult{ReturnCode: code, Stdout: stdout, Stderr: stderr}, nil
	}
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func TestManagedServicesCheckReportsReconciledAuthority(t *testing.T) {
	d, root := fixture(t)
	write(t, d.cfg.ManagedSpec, "schemaVersion: 3\nservices: {}\n")
	effective := `{"schemaVersion":3,"generation":1,"services":{}}`
	write(t, d.cfg.Effective, effective)
	var arguments []string
	d.run = func(argv []string, _ time.Duration) (nascommon.CommandResult, error) {
		arguments = argv
		if raw, _ := os.ReadFile(d.cfg.ManagedSpec); !strings.HasPrefix(string(raw), "schemaVersion: 3") {
			return nascommon.CommandResult{ReturnCode: 1, Stderr: `{"error":{"message":"unsupported schemaVersion 999"}}`}, nil
		}
		return nascommon.CommandResult{Stdout: `{"effective":` + effective + `}`}, nil
	}
	got := d.managedServicesCheck()
	if got.Status != OK || !strings.Contains(got.Summary, "0 services") {
		t.Fatalf("check = %+v", got)
	}
	if strings.Join(arguments, " ") != "/nonexistent/nas-v2 compile-snapshot --schema "+filepath.Join(root, "schema.json")+" --no-platform --spec "+d.cfg.ManagedSpec {
		t.Fatalf("argv = %v", arguments)
	}
	write(t, d.cfg.ManagedSpec, "schemaVersion: 999\nservices: {}\n")
	got = d.managedServicesCheck()
	if got.Status != Critical || !strings.Contains(got.Summary, "desired state is invalid") || !strings.Contains(text(got.Detail), "schemaVersion") {
		t.Fatalf("check = %+v", got)
	}
}

func TestManagedServicesCheckPassesPlatformWhenPresent(t *testing.T) {
	d, root := fixture(t)
	write(t, d.cfg.ManagedSpec, "x")
	write(t, d.cfg.Effective, `{"generation":1}`)
	var arguments []string
	d.run = func(argv []string, _ time.Duration) (nascommon.CommandResult, error) {
		arguments = argv
		return nascommon.CommandResult{Stdout: `{"effective":{"generation":1}}`}, nil
	}
	if got := d.platformPath(); got != d.cfg.PlatformFallback {
		t.Fatalf("platform = %s", got)
	}
	write(t, d.cfg.Platform, "{}")
	if got := d.platformPath(); got != d.cfg.Platform {
		t.Fatalf("platform = %s", got)
	}
	d.managedServicesCheck()
	if !strings.Contains(strings.Join(arguments, " "), "--platform "+filepath.Join(root, "platform.json")) {
		t.Fatalf("argv = %v", arguments)
	}
}

func TestManagedServicesCheckDetectsEffectiveDrift(t *testing.T) {
	d, _ := fixture(t)
	write(t, d.cfg.ManagedSpec, "x")
	write(t, d.cfg.Effective, `{"schemaVersion":3,"generation":3,"services":{"core":{"enabled":true}}}`)
	d.run = compiler(`{"effective":{"schemaVersion":3,"generation":4,"services":{"core":{"enabled":true}}}}`, 0, "")
	got := d.managedServicesCheck()
	if got.Status != Critical || !strings.Contains(got.Summary, "does not match the desired state") || !strings.Contains(text(got.Detail), "desiredGeneration=4, effectiveGeneration=3") {
		t.Fatalf("check = %+v", got)
	}
	write(t, d.cfg.Effective, `{"services":{"core":{"enabled":true}},"generation":4,"schemaVersion":3}`)
	if got := d.managedServicesCheck(); got.Status != OK || !strings.Contains(got.Summary, "1 services") {
		t.Fatalf("key order must not matter: %+v", got)
	}
}

func TestManagedServicesCheckReportsCompilerFailures(t *testing.T) {
	d, _ := fixture(t)
	write(t, d.cfg.ManagedSpec, "x")
	for name, test := range map[string]struct {
		run      func([]string, time.Duration) (nascommon.CommandResult, error)
		fragment string
	}{
		"message":   {compiler("", 1, `{"error":{"message":"missing platform capability: podman"}}`), "missing platform capability: podman"},
		"plain":     {compiler("", 1, "boom\n"), "boom"},
		"empty":     {compiler("", 1, ""), "compiler failed"},
		"timeout":   {compiler("", 124, "Command timed out"), "timed out"},
		"not json":  {compiler("nonsense", 0, ""), "invalid report"},
		"no report": {compiler(`{"other":1}`, 0, ""), "invalid report"},
		"null":      {compiler(`{"effective":null}`, 0, ""), "invalid report"},
	} {
		t.Run(name, func(t *testing.T) {
			d.run = test.run
			got := d.managedServicesCheck()
			if got.Status != Critical || !strings.Contains(got.Summary, "desired state is invalid") || !strings.Contains(text(got.Detail), test.fragment) ||
				!strings.Contains(text(got.Remediation), "nas-managed-services-control document") {
				t.Fatalf("check = %+v", got)
			}
		})
	}
}

func TestManagedServicesCheckReportsUnreadableAuthorityAndBadEffective(t *testing.T) {
	d, _ := fixture(t)
	if got := d.managedServicesCheck(); got.Status != Info || got.Observation != MissingObservation {
		t.Fatalf("a locked NAS has no readable desired state: %+v", got)
	}
	write(t, d.cfg.Ready, "")
	d.run = compiler(`{"effective":{"generation":1}}`, 0, "")
	got := d.managedServicesCheck()
	if got.Status != Critical || !strings.Contains(got.Summary, "unreadable") {
		t.Fatalf("check = %+v", got)
	}
	d.run = func([]string, time.Duration) (nascommon.CommandResult, error) {
		return nascommon.CommandResult{}, errors.New("spawn failed")
	}
	write(t, d.cfg.ManagedSpec, "x")
	if got = d.managedServicesCheck(); got.Status != Critical || !strings.Contains(got.Summary, "unreadable") {
		t.Fatalf("check = %+v", got)
	}
	d.run = compiler(`{"effective":{"generation":1}}`, 0, "")
	for _, content := range []string{"{", "[]", `"text"`} {
		write(t, d.cfg.Effective, content)
		if got = d.managedServicesCheck(); got.Status != Critical || !strings.Contains(got.Summary, "effective state is unreadable") {
			t.Fatalf("%q: %+v", content, got)
		}
	}
}

func TestManagedServicesCheckReportsMissingEffectiveState(t *testing.T) {
	d, _ := fixture(t)
	write(t, d.cfg.ManagedSpec, "x")
	d.run = compiler(`{"effective":{"schemaVersion":3,"generation":7,"services":{}}}`, 0, "")
	got := d.managedServicesCheck()
	if got.Status != Warning || !strings.Contains(got.Summary, "effective state is absent") || text(got.Detail) != d.cfg.Effective || !strings.Contains(text(got.Remediation), "reconcile") {
		t.Fatalf("check = %+v", got)
	}
}

func TestVersionCheck(t *testing.T) {
	d, _ := fixture(t)
	if got := d.versionCheck(); got.Status != Critical {
		t.Fatalf("missing: %+v", got)
	}
	write(t, d.cfg.VersionFile, "invalid")
	if got := d.versionCheck(); got.Summary != "Release version is invalid" {
		t.Fatalf("invalid: %+v", got)
	}
	for _, version := range []string{"2.2.0-alpha.7", "0.1.1", "2.1.0-alpha.22\n"} {
		write(t, d.cfg.VersionFile, version)
		if got := d.versionCheck(); got.Status != OK {
			t.Fatalf("%q: %+v", version, got)
		}
	}
}

func find(checks []Check, id string) *Check {
	for index := range checks {
		if checks[index].ID == id {
			return &checks[index]
		}
	}
	return nil
}

func TestSetupChecksCoverJournalAndStateConsistency(t *testing.T) {
	d, _ := fixture(t)
	if got := find(d.setupChecks(), "setup.state"); got == nil || !strings.HasPrefix(got.Summary, "Setup state is absent") {
		t.Fatalf("absent: %+v", got)
	}
	write(t, d.cfg.FirstStart, `{"status":"ready"}`)
	if got := find(d.setupChecks(), "setup.state"); got == nil || !strings.Contains(got.Summary, "Initial setup is not complete") {
		t.Fatalf("ready: %+v", got)
	}
	write(t, d.cfg.FirstStart, `{"status":"state-invalid"}`)
	if got := find(d.setupChecks(), "setup.state"); got.Status != Warning || !strings.Contains(got.Summary, "state-invalid") {
		t.Fatalf("drift: %+v", got)
	}
	write(t, d.cfg.SetupJournal, `{"status":"manual-recovery-required","error":"boundary"}`)
	write(t, d.cfg.SetupState, `{"status":"complete","planDigest":"bad"}`)
	checks := d.setupChecks()
	if got := find(checks, "setup.journal"); got.Status != Critical || text(got.Detail) != "boundary" {
		t.Fatalf("journal: %+v", got)
	}
	if got := find(checks, "setup.state"); got.Summary != "Completed setup state has no valid plan digest" {
		t.Fatalf("state: %+v", got)
	}
	if find(checks, "setup.commit-consistency") == nil {
		t.Fatal("commit disagreement not reported")
	}
	digest := strings.Repeat("a", 64)
	write(t, d.cfg.SetupJournal, `{"status":"failed","error":"retry"}`)
	write(t, d.cfg.SetupState, `{"status":"complete","planDigest":"`+digest+`"}`)
	checks = d.setupChecks()
	if got := find(checks, "setup.journal"); got.Status != Warning {
		t.Fatalf("journal: %+v", got)
	}
	if got := find(checks, "setup.state"); got.Status != OK {
		t.Fatalf("state: %+v", got)
	}
	write(t, d.cfg.SetupJournal, `{"status":"running"}`)
	write(t, d.cfg.SetupState, `{"status":"weird"}`)
	checks = d.setupChecks()
	if got := find(checks, "setup.journal"); got.Status != Info {
		t.Fatalf("journal: %+v", got)
	}
	if got := find(checks, "setup.state"); !strings.Contains(got.Summary, "invalid completion status") {
		t.Fatalf("state: %+v", got)
	}
	write(t, d.cfg.SetupJournal, `{"status":"mystery"}`)
	if got := find(d.setupChecks(), "setup.journal"); !strings.Contains(got.Summary, "unknown status") {
		t.Fatalf("journal: %+v", got)
	}
	write(t, d.cfg.SetupState, `{"status":"complete","planDigest":"`+digest+`"}`)
	write(t, d.cfg.SetupJournal, `{"status":"complete"}`)
	checks = d.setupChecks()
	if got := find(checks, "setup.state"); got.Status != OK || find(checks, "setup.commit-consistency") != nil {
		t.Fatalf("complete: %+v", checks)
	}
}

func TestSetupChecksRejectLooselyTypedFiles(t *testing.T) {
	d, _ := fixture(t)
	for _, content := range []string{"{", "[]", `{"status":5}`, `{"status":"complete","planDigest":7}`} {
		write(t, d.cfg.SetupState, content)
		checks := d.setupChecks()
		if len(checks) != 1 || checks[0].Status != Critical || checks[0].Summary != "Setup state is unreadable" {
			t.Fatalf("%q: %+v", content, checks)
		}
	}
}

func TestAuthorityLstatErrorsAreReportedAndOthersContinue(t *testing.T) {
	d, root := fixture(t)
	file := filepath.Join(root, "file")
	write(t, file, "x")
	registry := `[
	 {"name":"broken","source":"` + file + `/child","kind":"path","sensitive":false,"optional":false,"restoreStrategy":"path-policy","owner":"root","group":"root","rootMode":"0750"},
	 {"name":"absent","source":"` + root + `/absent","kind":"path","sensitive":false,"optional":true,"restoreStrategy":"path-policy","owner":"root","group":"root","rootMode":"0750"},
	 {"name":"required","source":"` + root + `/required","kind":"path","sensitive":false,"optional":false,"restoreStrategy":"path-policy","owner":"root","group":"root","rootMode":"0750"},
	 {"name":"present","source":"` + file + `","kind":"path","sensitive":false,"optional":false,"restoreStrategy":"path-policy","owner":"root","group":"root","rootMode":"0750"}]`
	d.cfg.State.RegistryJSON = &registry
	checks, digest := d.authorityChecks()
	if digest == nil {
		t.Fatal("no digest")
	}
	if got := find(checks, "state.authority.required"); got.Status != Info || got.Observation != MissingObservation {
		t.Errorf("absent while locked: %+v", got)
	}
	write(t, d.cfg.Ready, "")
	checks, _ = d.authorityChecks()
	for id, status := range map[string]Status{
		"state.authority.broken": Critical, "state.authority.absent": OK, "state.authority.required": Critical,
		"state.authority.present": OK, "state.registry": OK,
	} {
		if got := find(checks, id); got == nil || got.Status != status {
			t.Errorf("%s = %+v, want %s", id, got, status)
		}
	}
}

func TestAuthorityUnderStorageRootWaitsForUnlock(t *testing.T) {
	d, root := fixture(t)
	d.cfg.StorageRoot = filepath.Join(root, "data")
	if err := os.Mkdir(d.cfg.StorageRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	shadow := filepath.Join(d.cfg.StorageRoot, "config")
	write(t, shadow, "root-disk placeholder")
	local := filepath.Join(root, "data-local")
	write(t, local, "system configuration")
	registry := `[
	  {"name":"dataset","source":"` + shadow + `","kind":"path","sensitive":false,"optional":false,"restoreStrategy":"path-policy","owner":"root","group":"root","rootMode":"0750"},
	  {"name":"local","source":"` + local + `","kind":"path","sensitive":false,"optional":false,"restoreStrategy":"path-policy","owner":"root","group":"root","rootMode":"0750"}]`
	d.cfg.State.RegistryJSON = &registry
	checks, _ := d.authorityChecks()
	if got := find(checks, "state.authority.dataset"); got == nil || got.Status != Info || got.Observation != MissingObservation {
		t.Errorf("data storage before unlock: %+v", got)
	}
	if got := find(checks, "state.authority.local"); got == nil || got.Status != OK {
		t.Errorf("system storage before unlock: %+v", got)
	}
	write(t, d.cfg.Ready, "")
	checks, _ = d.authorityChecks()
	if got := find(checks, "state.authority.dataset"); got == nil || got.Status != OK {
		t.Errorf("data storage after unlock: %+v", got)
	}
}

func TestAuthoritySymlinksAndInvalidRegistryAreCritical(t *testing.T) {
	d, root := fixture(t)
	target := filepath.Join(root, "target")
	write(t, target, "x")
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	registry := `[{"name":"linked","source":"` + link + `","kind":"path","sensitive":false,"optional":false,"restoreStrategy":"path-policy","owner":"root","group":"root","rootMode":"0750"}]`
	d.cfg.State.RegistryJSON = &registry
	checks, _ := d.authorityChecks()
	if got := find(checks, "state.authority.linked"); got == nil || got.Status != Critical || !strings.Contains(text(got.Detail), "symlink") {
		t.Fatalf("link = %+v", got)
	}
	d.cfg.State = nasstate.DefaultConfig()
	checks, digest := d.authorityChecks()
	if digest != nil || len(checks) != 1 || checks[0].Status != Critical || checks[0].ID != "state.registry" {
		t.Fatalf("missing registry: %+v", checks)
	}
}

func TestUnifiedReportIsHealthyAndStatusFollowsWorstCheck(t *testing.T) {
	d, root := fixture(t)
	write(t, d.cfg.VersionFile, "2.1.0-alpha.22\n")
	digest := strings.Repeat("a", 64)
	write(t, d.cfg.SetupState, `{"schemaVersion":2,"status":"complete","planDigest":"`+digest+`"}`)
	write(t, d.cfg.SetupJournal, `{"schemaVersion":1,"status":"complete"}`)
	write(t, d.cfg.FirstStart, `{"status":"complete"}`)
	write(t, d.cfg.ManagedSpec, "x")
	write(t, d.cfg.Effective, `{"generation":1}`)
	write(t, d.cfg.Ready, "")
	copyDatabase(t, d)
	d.run = runningAppliance().run
	authority := filepath.Join(root, "authority")
	if err := os.Mkdir(authority, 0o755); err != nil {
		t.Fatal(err)
	}
	registry := `[{"name":"test","source":"` + authority + `","kind":"path","sensitive":false,"optional":false,"restoreStrategy":"path-policy","owner":"root","group":"root","rootMode":"0750"}]`
	d.cfg.State.RegistryJSON = &registry
	report := d.Build(false)
	if report.Status != "healthy" || ExitCode(report) != 0 || report.RegistryDigest == nil || find(report.Checks, "state.registry") == nil {
		t.Fatalf("report = %+v", report)
	}
	if report.Summary.Critical != 0 || report.Summary.OK < 5 {
		t.Fatalf("summary = %+v", report.Summary)
	}
	d.operationState = func() (oplock.State, error) { return oplock.State{BusyClasses: []string{"state"}}, nil }
	busy := d.Build(false)
	if busy.Status != "healthy" || find(busy.Checks, "operations.coordinator").Status != Info || busy.Summary.Info != report.Summary.Info+1 {
		t.Fatalf("busy = %+v", busy)
	}
	write(t, d.cfg.VersionFile, "bad")
	if report = d.Build(false); report.Status != "critical" || ExitCode(report) != 2 {
		t.Fatalf("report = %+v", report)
	}
}

func TestUnsafeOperationRootIsReportedInsteadOfCrashing(t *testing.T) {
	d, _ := fixture(t)
	d.operationState = func() (oplock.State, error) { return oplock.State{}, errors.New("unsafe operation root") }
	report := d.Build(false)
	coordinator := find(report.Checks, "operations.coordinator")
	if coordinator == nil || coordinator.Status != Warning || !strings.Contains(text(coordinator.Detail), "unsafe operation root") {
		t.Fatalf("coordinator = %+v", coordinator)
	}
	if report.Status == "healthy" {
		t.Fatal("an unreadable coordinator must degrade the report")
	}
	if !strings.Contains(string(report.Operations), "unsafe operation root") {
		t.Fatalf("operations = %s", report.Operations)
	}
}

func TestDoctorWarnsAboutCoordinationEnvironmentContamination(t *testing.T) {
	d, _ := fixture(t)
	d.cfg.InheritedToken = true
	checks := d.operationHygieneChecks(false)
	if got := find(checks, "operations.inherited-token"); got == nil || got.Status != Warning {
		t.Fatalf("checks = %+v", checks)
	}
	d.cfg.InheritedToken = false
	if checks = d.operationHygieneChecks(false); len(checks) != 0 {
		t.Fatalf("checks = %+v", checks)
	}
}

func TestDeepOperationHygiene(t *testing.T) {
	d, root := fixture(t)
	checks := d.operationHygieneChecks(true)
	if got := checks[len(checks)-1]; got.Status != Warning || !strings.Contains(got.Summary, "absent") {
		t.Fatalf("absent: %+v", got)
	}
	operations := filepath.Join(root, "operations")
	if err := os.Mkdir(operations, 0o755); err != nil {
		t.Fatal(err)
	}
	d.cfg.OperationGroup = "definitely-not-a-group-name"
	checks = d.operationHygieneChecks(true)
	if got := checks[len(checks)-1]; got.Status != Critical || !strings.Contains(got.Summary, "group is missing") {
		t.Fatalf("group: %+v", got)
	}
	current, err := user.LookupGroup("root")
	if err != nil {
		t.Skip("root group lookup unavailable")
	}
	_ = current
	d.cfg.OperationGroup = "root"
	checks = d.operationHygieneChecks(true)
	if got := checks[len(checks)-1]; got.Status != Critical || !strings.Contains(got.Summary, "unsafe") {
		t.Fatalf("mode: %+v", got)
	}
	if os.Geteuid() == 0 {
		if err := os.Chmod(operations, os.ModeSetgid|0o770); err != nil {
			t.Fatal(err)
		}
		checks = d.operationHygieneChecks(true)
		if got := checks[len(checks)-1]; got.Status != OK {
			t.Fatalf("policy: %+v", got)
		}
	}
}

func TestHumanReportSurfacesSummaryAndRemediation(t *testing.T) {
	detail, next := "a disk is missing", "Replace the disk"
	report := Report{
		Status: "degraded", Summary: Summary{OK: 2, Warning: 1, Info: 1},
		Checks: []Check{{ID: "setup.state", Status: Warning, Summary: "Setup needs attention", Detail: &detail, Remediation: &next}},
	}
	rendered := Human(report)
	for _, want := range []string{"NAS doctor: degraded", "Checks: 2 ok, 1 warning, 0 critical, 1 info", "Next: Replace the disk", "— a disk is missing"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("%q missing from\n%s", want, rendered)
		}
	}
}

func TestCommandLine(t *testing.T) {
	env := func(key string) (string, bool) {
		if key == "NAS_V2_SPEC" {
			return "/nonexistent/services.yaml", true
		}
		return "", false
	}
	var out, errOut strings.Builder
	if code := Run([]string{"--help"}, env, &out, &errOut); code != 0 || !strings.Contains(out.String(), "usage: nas-doctor") {
		t.Fatalf("help: %d %q", code, out.String())
	}
	out.Reset()
	if code := Run([]string{"definitely-not-a-command"}, env, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage: nas-doctor") {
		t.Fatalf("unknown: %d %q", code, errOut.String())
	}
}

func TestAwaitOperationLetsARunningOperationFinish(t *testing.T) {
	d, _ := fixture(t)
	asked := 0
	d.operationState = func() (oplock.State, error) {
		asked++
		if asked < 3 {
			return oplock.State{BusyClasses: []string{"secrets"}}, nil
		}
		return oplock.State{}, nil
	}
	d.awaitOperation(time.Minute, time.Millisecond)
	if asked != 3 {
		t.Errorf("asked %d times, want 3", asked)
	}
	d.operationState = func() (oplock.State, error) { return oplock.State{BusyClasses: []string{"update"}}, nil }
	d.awaitOperation(5*time.Millisecond, time.Millisecond) // returns although the operation still runs
}
