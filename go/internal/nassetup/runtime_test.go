package nassetup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

func TestRunMapsResultsTimeoutsAndFailures(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		switch argv[0] {
		case "slow":
			return Completed{ReturnCode: 124}, nil
		case "bad":
			return Completed{ReturnCode: 2, Stdout: "fallback"}, nil
		}
		return Completed{Stdout: "out", Stderr: "err"}, nil
	}
	completed, err := s.run([]string{"tool", "arg"}, RunOpts{Timeout: 7 * time.Second, Env: map[string]string{"A": "B"}})
	mustOK(t, err)
	if completed.Stdout != "out" || strings.Join(completed.Command, " ") != "tool arg" {
		t.Fatalf("completed %+v", completed)
	}
	if runner.calls[0].opts.Timeout != 7*time.Second || runner.calls[0].opts.Env["A"] != "B" {
		t.Fatalf("options %+v", runner.calls[0].opts)
	}
	_, err = s.run([]string{"slow"}, RunOpts{Timeout: 3 * time.Second})
	mustErr(t, err, "timed out after 3 seconds")
	_, err = s.run([]string{"bad"}, RunOpts{})
	mustErr(t, err, "fallback")
	unchecked, err := s.run([]string{"bad"}, RunOpts{NoCheck: true})
	mustOK(t, err)
	if unchecked.ReturnCode != 2 {
		t.Fatalf("return code %d", unchecked.ReturnCode)
	}
	if runner.calls[len(runner.calls)-1].opts.Timeout != s.Cfg.CommandTimeout {
		t.Fatal("the configured timeout must apply by default")
	}
}

func TestAdminCommandHandlesAdminRootAndOtherUsers(t *testing.T) {
	s, _, root := newTestSetup(t)
	home := filepath.Join(s.Cfg.LocalHomeRoot(), "admin")
	s.LookupUser = func(name string) (UserInfo, error) {
		return UserInfo{Name: name, UID: 1000, GID: 100, Home: home}, nil
	}
	s.Username = func() string { return BootstrapAdminUser }
	command, err := s.adminCommand([]string{"x"})
	mustOK(t, err)
	if strings.Join(command, " ") != "x" {
		t.Fatalf("the administrator runs commands directly: %v", command)
	}
	s.Username = func() string { return "root" }
	command, err = s.adminCommand([]string{"x"})
	mustOK(t, err)
	if strings.Join(command[:4], " ") != "runuser -u akadmin --" {
		t.Fatalf("root must switch user: %v", command)
	}
	rendered := strings.Join(command, " ")
	for _, want := range []string{"HOME=" + home, "--chdir=" + home} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("%s missing from %v", want, command)
		}
	}
	s.Euid = func() int { return 1000 }
	s.Username = func() string { return "bob" }
	_, err = s.adminCommand([]string{"x"})
	mustErr(t, err, "Run nas-setup")
	_ = root
}

func TestRootRunsAdministratorCommandsWithTheZFSPasswdHome(t *testing.T) {
	s, _, root := newTestSetup(t)
	writeJSON(t, s.Cfg.AdminStatePath, map[string]any{"username": "nasadmin"})
	s.LookupUser = func(name string) (UserInfo, error) {
		return UserInfo{Name: name, UID: 1002, GID: 100, Home: "/tank/homes/nasadmin"}, nil
	}
	command, err := s.adminCommand([]string{"nas-secrets", "init"})
	mustOK(t, err)
	rendered := strings.Join(command, " ")
	if !strings.Contains(rendered, "HOME=/tank/homes/nasadmin") || !strings.Contains(rendered, "--chdir=/tank/homes/nasadmin") ||
		strings.Contains(rendered, "/home/nasadmin") {
		t.Fatalf("unexpected home in %v", command)
	}
	s.LookupUser = func(string) (UserInfo, error) { return UserInfo{}, os.ErrNotExist }
	_, err = s.adminCommand([]string{"x"})
	mustErr(t, err, "does not exist")
	_ = root
}

func TestLocalAdministratorUsernameFallsBackToBootstrap(t *testing.T) {
	s, _, _ := newTestSetup(t)
	if got := s.localAdministratorUsername(); got != BootstrapAdminUser {
		t.Fatalf("missing state: %s", got)
	}
	for _, value := range []any{map[string]any{"username": 7}, map[string]any{"username": "../x"}, map[string]any{}} {
		writeJSON(t, s.Cfg.AdminStatePath, value)
		if got := s.localAdministratorUsername(); got != BootstrapAdminUser {
			t.Fatalf("%v: %s", value, got)
		}
	}
	mustOK(t, os.WriteFile(s.Cfg.AdminStatePath, []byte("{broken"), 0o600))
	if got := s.localAdministratorUsername(); got != BootstrapAdminUser {
		t.Fatalf("corrupt state: %s", got)
	}
	writeJSON(t, s.Cfg.AdminStatePath, map[string]any{"username": "nasadmin"})
	if got := s.localAdministratorUsername(); got != "nasadmin" {
		t.Fatalf("configured: %s", got)
	}
}

func TestPrivilegedRunnerBranches(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	_, err := s.runRoot([]string{"x"}, RunOpts{})
	mustOK(t, err)
	if got := runner.lines(); len(got) != 1 || got[0] != "x" {
		t.Fatalf("root runs directly: %v", got)
	}
	s.Euid = func() int { return 1000 }
	runner.calls = nil
	_, err = s.runRoot([]string{"x"}, RunOpts{})
	mustOK(t, err)
	if got := runner.lines(); len(got) != 2 || got[0] != "sudo -n -v" || got[1] != "sudo -n -- x" {
		t.Fatalf("sudo path: %v", got)
	}
	runner.handler = func([]string, RunOpts, string) (Completed, error) { return exit(1, "expired"), nil }
	_, err = s.runRoot([]string{"x"}, RunOpts{})
	mustErr(t, err, "authorization expired: expired")
}

func TestBoundedPrivilegedCommandsBoundTheSudoRefresh(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	s.Euid = func() int { return 1000 }
	_, err := s.runRoot([]string{"nas-zfs-mount-check"}, RunOpts{NoCheck: true, Timeout: 12 * time.Second})
	mustOK(t, err)
	_, err = s.runRoot([]string{"systemctl", "start", "unit"}, RunOpts{})
	mustOK(t, err)
	first, second, third := runner.calls[0], runner.calls[1], runner.calls[2]
	if first.line() != "sudo -n -v" || !first.opts.NoCheck || first.opts.Timeout != 12*time.Second {
		t.Fatalf("bounded refresh: %+v", first)
	}
	if second.opts.Timeout != 12*time.Second {
		t.Fatalf("the command keeps its bound: %+v", second)
	}
	if third.line() != "sudo -n -v" || third.opts.Timeout != s.Cfg.CommandTimeout {
		t.Fatalf("unbounded refresh: %+v", third)
	}
}

func TestNoninteractiveRootRunnerDeniesNonAdminWithoutSudo(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	s.Euid = func() int { return 1000 }
	s.Username = func() string { return "bob" }
	result, err := s.runRootNoninteractive([]string{"x"}, RunOpts{})
	mustOK(t, err)
	if result.ReturnCode != 1 || len(runner.calls) != 0 {
		t.Fatalf("non-administrators must be refused locally: %+v", result)
	}
	s.Username = func() string { return BootstrapAdminUser }
	_, err = s.runRootNoninteractive([]string{"x"}, RunOpts{})
	mustOK(t, err)
	if got := runner.lines(); len(got) != 1 || got[0] != "sudo -n -- x" {
		t.Fatalf("administrator: %v", got)
	}
}

func TestInteractivePrivilegedRootModeUsesAnAccessibleSetupDirectory(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	s.Cfg.AllowRoot = true
	_, err := s.runInteractivePrivileged([]string{"x"}, RunOpts{})
	mustOK(t, err)
	if want := "env --chdir=" + filepath.Dir(s.Cfg.StatePath) + " x"; runner.lines()[0] != want {
		t.Fatalf("%q != %q", runner.lines()[0], want)
	}
	s.Euid = func() int { return 1000 }
	s.Username = func() string { return BootstrapAdminUser }
	runner.calls = nil
	_, err = s.runInteractivePrivileged([]string{"x"}, RunOpts{})
	mustOK(t, err)
	if got := runner.lines(); len(got) != 1 || got[0] != "x" {
		t.Fatalf("a non-root administrator runs the command as itself: %v", got)
	}
}

func TestCoordinationRequiresActiveToken(t *testing.T) {
	s, _, _ := newTestSetup(t)
	s.CoordinationToken = func() (string, error) { return "", os.ErrNotExist }
	_, err := s.coordinatedChild([]string{"x"})
	mustErr(t, err, "without an active")
	s.CoordinationToken = func() (string, error) { return "abc", nil }
	command, err := s.coordinatedChild([]string{"x"})
	mustOK(t, err)
	if want := "env " + oplock.CoordinationTokenEnv + "=abc x"; strings.Join(command, " ") != want {
		t.Fatalf("%v", command)
	}
}

func TestRequireSetupOperatorBranches(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	s.Cfg.AllowRoot = true
	mustOK(t, s.requireSetupOperator())
	if len(runner.calls) != 0 {
		t.Fatal("the Cockpit-authorized root path must not call sudo")
	}
	s.Cfg.AllowRoot = false
	s.Euid = func() int { return 1000 }
	s.Username = func() string { return "bob" }
	mustErr(t, s.requireSetupOperator(), "Run mutating")
	s.Username = func() string { return BootstrapAdminUser }
	mustOK(t, s.requireSetupOperator())
	if call := runner.calls[0]; call.line() != "sudo -v" || !call.opts.NoCapture {
		t.Fatalf("interactive validation: %+v", call)
	}
}

func TestMaintainedSudoAuthorizationRootPath(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	s.Cfg.AllowRoot = true
	release, err := s.maintainedSudoAuthorization()
	mustOK(t, err)
	release()
	release()
	if len(runner.calls) != 0 {
		t.Fatal("root needs no sudo")
	}
	s.Euid = func() int { return 1000 }
	s.Cfg.AllowRoot = false
	s.Username = func() string { return BootstrapAdminUser }
	release, err = s.maintainedSudoAuthorization()
	mustOK(t, err)
	release()
	release()
}

func TestReadConfigSourceFileStdinAndErrors(t *testing.T) {
	s, _, root := newTestSetup(t)
	path := filepath.Join(root, "config.json")
	valid := `{"schemaVersion":2,"storage":{"createPool":false},"accounts":[],"services":{}}`
	mustOK(t, os.WriteFile(path, []byte(valid), 0o600))
	config, err := s.readConfigSource(path)
	mustOK(t, err)
	if config.SchemaVersion != 2 {
		t.Fatalf("%+v", config)
	}
	for _, body := range []string{"[]", "{", `{"schemaVersion":2,"unexpected":1}`} {
		mustOK(t, os.WriteFile(path, []byte(body), 0o600))
		_, err = s.readConfigSource(path)
		mustErr(t, err, "Unable to read setup JSON")
	}
	_, err = s.readConfigSource(filepath.Join(root, "missing.json"))
	mustErr(t, err, "Unable to read setup JSON")
	s.Stdin = strings.NewReader(valid)
	_, err = s.readConfigSource("-")
	mustOK(t, err)
}

func TestPoolAndDatasetExistenceAreCommandStatus(t *testing.T) {
	for _, code := range []int{0, 1} {
		s, runner, _ := newTestSetup(t)
		runner.handler = func([]string, RunOpts, string) (Completed, error) { return Completed{ReturnCode: code}, nil }
		pool, err := s.poolExists(defaultProbe)
		mustOK(t, err)
		dataset, err := s.datasetExists(defaultProbe)
		mustOK(t, err)
		if pool != (code == 0) || dataset != (code == 0) {
			t.Fatalf("code %d: pool %v dataset %v", code, pool, dataset)
		}
		if got := runner.lines(); got[0] != "zpool list -H tank" || got[1] != "zfs list -H tank/nas" {
			t.Fatalf("%v", got)
		}
	}
}

func TestSecretGatedServicesStartOnlyInstalledUnits(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if hasPrefix(argv, []string{"systemctl", "cat"}) {
			if argv[2] == "alertmanager.service" || argv[2] == "alertmanager-ntfy.service" {
				return Completed{}, nil
			}
			return Completed{ReturnCode: 4}, nil
		}
		return Completed{}, nil
	}
	mustOK(t, s.ensureSecretGatedServices())
	lines := runner.lines()
	for _, want := range []string{"systemctl start alertmanager.service", "systemctl start alertmanager-ntfy.service"} {
		if index(lines, want) < 0 {
			t.Fatalf("%s missing from %v", want, lines)
		}
	}
	if index(lines, "systemctl start ntfy-sh.service") >= 0 {
		t.Fatal("a missing unit must not be started")
	}
}

func TestInstalledPreflightKeepsReleaseIntegrityChecksWithoutDeveloperTooling(t *testing.T) {
	if InstalledPreflightEnv["NAS_PREFLIGHT_VERIFY_MANIFEST"] != "0" || InstalledPreflightEnv["NAS_PREFLIGHT_REQUIRE_COMPLETE"] != "0" {
		t.Fatal("integrity flags changed")
	}
	for _, name := range []string{"COCKPIT_BUNDLE", "FUZZ", "NIX", "TESTS", "TOOLING"} {
		if InstalledPreflightEnv["NAS_PREFLIGHT_SKIP_"+name] != "1" {
			t.Fatalf("%s must be skipped", name)
		}
	}
	s, runner, _ := newTestSetup(t)
	if !s.preflightReady() {
		t.Fatal("preflight must be ready")
	}
	call := runner.calls[0]
	if call.line() != "nas-preflight" || !call.opts.NoCheck || call.opts.Env["NAS_PREFLIGHT_SKIP_TESTS"] != "1" {
		t.Fatalf("%+v", call)
	}
}

func TestControlPlaneAuthoritiesAreBootSideAndNeverZFSPromoted(t *testing.T) {
	for _, name := range []string{"NAS_BOOTSTRAP_RUNTIME_ROOT", "NAS_KEEPASS_DATABASE", "NAS_ZFS_ROOT", "NAS_SHARE_ROOT", "NAS_ADMIN_STATE"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	cfg, err := ConfigFromEnv()
	mustOK(t, err)
	if cfg.BootstrapRuntimeRoot != "/var/lib/nas-control-plane" {
		t.Fatalf("bootstrap root %s", cfg.BootstrapRuntimeRoot)
	}
	if !strings.HasPrefix(cfg.KeepassDatabase, cfg.BootstrapRuntimeRoot+"/") {
		t.Fatalf("the KeePass database must live boot-side: %s", cfg.KeepassDatabase)
	}
	if cfg.ShareRoot != "/tank/shares" || cfg.LocalHomeRoot() != "/tank/homes" {
		t.Fatalf("ZFS-backed roots: %s %s", cfg.ShareRoot, cfg.LocalHomeRoot())
	}
	if cfg.AuthentikToken() != "/var/lib/nas-control-plane/authentik-credentials/api-token" {
		t.Fatalf("token path %s", cfg.AuthentikToken())
	}
}

func TestConfigFromEnvReadsLimits(t *testing.T) {
	t.Setenv("NAS_FIRST_START_JOB_RETAIN_COUNT", "3")
	t.Setenv("NAS_FIRST_START_JOB_RETAIN_SECONDS", "0")
	t.Setenv("NAS_SETUP_COMMAND_TIMEOUT_SECONDS", "1")
	t.Setenv("NAS_SETUP_COMMAND_MAX_OUTPUT_BYTES", "4096")
	t.Setenv("NAS_SETUP_STORAGE_BIN", "/nix/store/x-nas-setup-storage")
	cfg, err := ConfigFromEnv()
	mustOK(t, err)
	if cfg.JobRetainCount != 3 || cfg.JobRetainSeconds != 0 || cfg.CommandTimeout != time.Second || cfg.CommandMaxOutput != 4096 {
		t.Fatalf("limits %+v", cfg)
	}
	if cfg.StorageBin != "/nix/store/x-nas-setup-storage" {
		t.Fatalf("storage helper %s", cfg.StorageBin)
	}
}

func TestFailureMessagesRedactTheCoordinationToken(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func([]string, RunOpts, string) (Completed, error) {
		return Completed{ReturnCode: 3, Stderr: "refused"}, nil
	}
	_, err := s.run([]string{"env", oplock.CoordinationTokenEnv + "=token-value", "nas-secrets", "init"}, RunOpts{})
	mustErr(t, err, "nas-secrets init: refused")
	if strings.Contains(err.Error(), "token-value") {
		t.Fatalf("the token reached the message: %v", err)
	}
}

func TestConfigFromEnvRefusesUnusableLimits(t *testing.T) {
	for name, values := range map[string][]string{
		"NAS_SETUP_COMMAND_TIMEOUT_SECONDS":  {"", "0", "-3", "0.5", "inf", "NaN", "1e300", "604801"},
		"NAS_SETUP_COMMAND_MAX_OUTPUT_BYTES": {"10", "9223372036854775807"},
		"NAS_FIRST_START_JOB_RETAIN_COUNT":   {"0", "many", "1001"},
		"NAS_FIRST_START_JOB_RETAIN_SECONDS": {"-1", "9223372036854775807", "9223372036854775808"},
	} {
		for _, value := range values {
			t.Run(name+"="+value, func(t *testing.T) {
				t.Setenv(name, value)
				_, err := ConfigFromEnv()
				mustErr(t, err, name)
			})
		}
	}
}
