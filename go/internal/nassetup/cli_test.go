package nassetup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
)

func runCLI(t *testing.T, s *Setup, stdin string, args ...string) (int, string, string) {
	t.Helper()
	s.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	code := s.Run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestValidateConfigCLIOutputsSchemaTwo(t *testing.T) {
	s, _, root := newTestSetup(t)
	path := filepath.Join(root, "config.json")
	mustOK(t, os.WriteFile(path, []byte(`{"schemaVersion":2,"storage":{"createPool":false},"accounts":[]}`), 0o600))
	code, stdout, stderr := runCLI(t, s, "", "validate-config", path)
	if code != 0 || stderr != "" {
		t.Fatalf("%d %s", code, stderr)
	}
	var out struct {
		SchemaVersion int `json:"schemaVersion"`
	}
	mustOK(t, json.Unmarshal([]byte(stdout), &out))
	if out.SchemaVersion != 2 {
		t.Fatal(stdout)
	}
	code, _, stderr = runCLI(t, s, "", "validate-config", filepath.Join(root, "missing.json"))
	if code != 1 || !strings.HasPrefix(stderr, "nas-setup: ") {
		t.Fatalf("%d %q", code, stderr)
	}
}

func TestCLIUsageErrorsExitWithStatusTwo(t *testing.T) {
	s, _, _ := newTestSetup(t)
	for _, args := range [][]string{
		{}, {"bogus"}, {"first-start"}, {"first-start", "--config", "x"}, {"first-start", "--config", "x", "--confirm-plan-digest", "short"},
		{"first-start", "--config", "x", "--confirm-plan-digest", strings.Repeat("a", 64), "--keepass-password-stdin", "--secret-payload-stdin"},
		{"validate-config"}, {"reconcile-first-start"}, {"account"}, {"account", "apply"}, {"account", "bogus"}, {"account", "disable"},
		{"status", "extra"}, {"prepare-first-start"}, {"first-start", "--no-such-flag"},
	} {
		if code, _, stderr := runCLI(t, s, "", args...); code != 2 || !strings.Contains(stderr, "usage: nas-setup") {
			t.Errorf("%v: %d %q", args, code, stderr)
		}
	}
}

func TestCLIHelpExitsZero(t *testing.T) {
	s, _, _ := newTestSetup(t)
	for _, args := range [][]string{{"--help"}, {"-h"}} {
		code, stdout, _ := runCLI(t, s, "", args...)
		if code != 0 || !strings.Contains(stdout, "first-start") || !strings.Contains(stdout, "account apply") {
			t.Errorf("%v: %d %q", args, code, stdout)
		}
	}
}

func TestFirstStartCLISecretInputUsesTheSameBackendContract(t *testing.T) {
	digest := strings.Repeat("a", 64)
	argv := []string{"first-start", "--config", "/config.json", "--confirm-plan-digest", digest, "--secret-payload-stdin"}
	for _, tc := range []struct {
		payload  string
		accepted bool
	}{
		{validSecrets, true},
		{strings.Replace(validSecrets, `"administrator":{"username":"admin","name":"Administrator","email":"admin@example.test","password":"long-enough-password"}`, `"administrator":{}`, 1), false},
		{strings.Replace(validSecrets, "long-enough-password", "administrator:password", 1), false},
		{validSecrets + "\nextra", false},
		{"x" + strings.Repeat("y", 8192), false},
	} {
		s, _, _ := newTestSetup(t)
		var got *FirstStartArgs
		s.Acquire = func(string, []string, bool, func() error) error { return nil }
		// Intercept at the lock: the secrets are parsed before it is taken.
		called := false
		s.Acquire = func(_ string, _ []string, _ bool, _ func() error) error { called = true; return nil }
		code, stdout, stderr := runCLI(t, s, tc.payload, argv...)
		if tc.accepted {
			if !called {
				t.Errorf("accepted payload did not reach first start: %d %s", code, stderr)
			}
		} else if code != 1 || called {
			t.Errorf("%.30q: code %d called %v", tc.payload, code, called)
		}
		for _, secretValue := range []string{"valid keepass passphrase", "long-enough-password"} {
			if strings.Contains(stdout+stderr, secretValue) {
				t.Errorf("a secret leaked: %s", stderr)
			}
		}
		_ = got
	}
}

func TestCLIAccountApplyRejectsConflictingPasswordSources(t *testing.T) {
	s, _, _ := newTestSetup(t)
	code, _, stderr := runCLI(t, s, "", "account", "apply", "--username", "alice", "--set-password", "--password-stdin")
	if code != 1 || !strings.Contains(stderr, "Choose only one") {
		t.Fatalf("%d %q", code, stderr)
	}
	code, _, stderr = runCLI(t, s, "", "account", "apply", "--username", "../x")
	if code != 1 || !strings.Contains(stderr, "unsafe") {
		t.Fatalf("%d %q", code, stderr)
	}
}

func accountHost(runner *fakeRunner, existing string) {
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		line := strings.Join(argv, " ")
		switch {
		case strings.Contains(line, "export-account"):
			if existing == "" {
				return exit(1, "account does not exist"), nil
			}
			return ok(existing), nil
		case strings.Contains(line, "apply-accounts"):
			return ok(`{"updated":["alice"]}`), nil
		}
		return Completed{}, nil
	}
}

func sentAccount(t *testing.T, runner *fakeRunner) (map[string]any, string) {
	t.Helper()
	call := runner.findLine("apply-accounts")
	if call == nil {
		t.Fatal("apply-accounts did not run")
	}
	var document struct {
		Accounts []map[string]any `json:"accounts"`
	}
	mustOK(t, json.Unmarshal([]byte(call.input), &document))
	return document.Accounts[0], call.input
}

func TestAccountApplyCreatesWithDefaultsAndPasswordFromStdin(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	accountHost(runner, "")
	code, stdout, stderr := runCLI(t, s, "alice-password-1\n", "account", "apply", "--username", "alice", "--password-stdin")
	if code != 0 {
		t.Fatalf("%d %s", code, stderr)
	}
	account, raw := sentAccount(t, runner)
	if account["email"] != "alice@invalid.local" || account["active"] != true || account["password"] != "alice-password-1" ||
		account["groups"].([]any)[0] != "nas_users" {
		t.Fatalf("%v", account)
	}
	if strings.Contains(stdout+stderr, "alice-password-1") || strings.Contains(strings.Join(runner.lines(), "\n"), "alice-password-1") {
		t.Fatal("the password must only travel on stdin")
	}
	var out struct {
		Account          map[string]any `json:"account"`
		ShareDirectories []string       `json:"shareDirectories"`
	}
	mustOK(t, json.Unmarshal([]byte(stdout), &out))
	if len(out.ShareDirectories) != 1 || !strings.HasSuffix(out.ShareDirectories[0], "/users/alice") || out.Account["updated"] == nil {
		t.Fatalf("%s", stdout)
	}
	_ = raw
}

func TestAccountApplyKeepsExistingRolesAndAddsAdministrator(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	accountHost(runner, `{"username":"alice","name":"Alice","email":"a@example.test","active":true,"groups":["nas_users"],"attributes":{}}`)
	code, _, stderr := runCLI(t, s, "", "account", "apply", "--username", "alice", "--administrator")
	if code != 0 {
		t.Fatalf("%s", stderr)
	}
	account, _ := sentAccount(t, runner)
	groups := account["groups"].([]any)
	if len(groups) != 2 || !containsAny(groups, "nas_users") || !containsAny(groups, "nas_admin") || account["name"] != "Alice" || account["password"] != nil {
		t.Fatalf("%v", account)
	}
}

func TestAccountApplyDisabledCollapsesRolesAndRejectsCombinations(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	accountHost(runner, `{"username":"alice","name":"Alice","email":"a@example.test","active":true,"groups":["nas_users"],"attributes":{}}`)
	code, _, stderr := runCLI(t, s, "", "account", "apply", "--username", "alice", "--disabled")
	if code != 0 {
		t.Fatalf("%s", stderr)
	}
	account, _ := sentAccount(t, runner)
	if account["active"] != false || account["groups"].([]any)[0] != "nas_disabled" {
		t.Fatalf("%v", account)
	}
	for _, extra := range [][]string{{"--group", "nas_users"}, {"--administrator"}} {
		code, _, stderr = runCLI(t, s, "", append([]string{"account", "apply", "--username", "alice", "--disabled"}, extra...)...)
		if code != 1 || !strings.Contains(stderr, "Do not combine") {
			t.Errorf("%v: %d %s", extra, code, stderr)
		}
	}
	code, _, stderr = runCLI(t, s, "", "account", "apply", "--username", "akadmin")
	if code != 1 || !strings.Contains(stderr, "bootstrap account") {
		t.Fatalf("%d %s", code, stderr)
	}
	code, _, stderr = runCLI(t, s, "", "account", "apply", "--username", "alice", "--group", "bad group")
	if code != 1 || !strings.Contains(stderr, "invalid group") {
		t.Fatalf("a malformed group is rejected at the boundary: %d %s", code, stderr)
	}
}

func TestADisabledAccountGetsNoRoleBeforeItIsEnabled(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	accountHost(runner, `{"username":"alice","name":"Alice","email":"a@example.test","active":false,"groups":["nas_disabled"],"attributes":{}}`)
	for wanted, arguments := range map[string][]string{
		"--enabled":            {"--group", "nas_users"},
		"alice is disabled":    {"--administrator"},
		"use --disabled":       {"--group", "nas_disabled"},
		"removed its roles":    {"--enabled"},
		"not an identity role": {"--group", "application.files.use"},
	} {
		code, _, stderr := runCLI(t, s, "", append([]string{"account", "apply", "--username", "alice"}, arguments...)...)
		if code != 1 || !strings.Contains(stderr, wanted) || runner.findLine("apply-accounts") != nil {
			t.Errorf("%v: %d %s", arguments, code, stderr)
		}
	}
	if code, _, stderr := runCLI(t, s, "", "account", "apply", "--username", "alice", "--name", "Al"); code != 0 {
		t.Fatal(stderr)
	}
	if account, _ := sentAccount(t, runner); account["active"] != false || account["groups"].([]any)[0] != "nas_disabled" {
		t.Fatalf("a new name enabled the account: %v", account)
	}
}

func TestAccountDisablePreservesUnknownFieldsAndDisablesTheAccount(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	accountHost(runner, `{"username":"alice","name":"Alice","email":"a@example.test","active":true,"groups":["nas_users"],"attributes":{},"pk":7}`)
	code, stdout, stderr := runCLI(t, s, "", "account", "disable", "alice")
	var disabled struct {
		Updated []string `json:"updated"`
	}
	if code != 0 || json.Unmarshal([]byte(stdout), &disabled) != nil || len(disabled.Updated) != 1 {
		t.Fatalf("%d %s %s", code, stdout, stderr)
	}
	account, _ := sentAccount(t, runner)
	if account["active"] != false || account["groups"].([]any)[0] != "nas_disabled" || account["pk"] != float64(7) {
		t.Fatalf("%v", account)
	}
	if code, _, stderr = runCLI(t, s, "", "account", "disable", "../x"); code != 1 || !strings.Contains(stderr, "unsafe") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestReconcileAndPrepareCommandsUseTheirLocks(t *testing.T) {
	s, runner, root := newTestSetup(t)
	readyHost(runner, true)
	var actions []string
	s.Acquire = func(action string, classes []string, blocking bool, fn func() error) error {
		actions = append(actions, action+":"+strings.Join(classes, ",")+":"+map[bool]string{true: "blocking", false: "try"}[blocking])
		return fn()
	}
	config := filepath.Join(root, "first-start.json")
	mustOK(t, os.WriteFile(config, []byte(testConfig), 0o600))
	code, stdout, stderr := runCLI(t, s, "", "prepare-first-start", "--config", config)
	if code != 0 || !strings.Contains(stdout, `"status": "ready"`) {
		t.Fatalf("%d %s %s", code, stdout, stderr)
	}
	if published := readJSON(t, s.Cfg.FirstStartStatusPath); published["status"] != "ready" {
		t.Fatalf("%v", published)
	}
	writeJSON(t, s.Cfg.JournalPath, journalDocument("manual-recovery-required", "identity-accounts"))
	code, stdout, stderr = runCLI(t, s, "", "reconcile-first-start", "--note", "fixed it")
	if code != 0 || !strings.Contains(stdout, `"status": "reconciled"`) {
		t.Fatalf("%d %s %s", code, stdout, stderr)
	}
	code, _, _ = runCLI(t, s, "", "account", "disable", "alice")
	_ = code
	want := []string{"reconcile-first-start:first-start,state:try", "account-disable:identity,runtime:blocking"}
	if strings.Join(actions, ";") != strings.Join(want, ";") {
		t.Fatalf("%v", actions)
	}
}

func TestStorageOptionsCommandListsDevices(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = storageHost(false, map[string]any{"blockdevices": []any{
		map[string]any{"path": "/dev/vdb", "maj:min": "8:16", "type": "disk", "mountpoints": []any{nil}, "size": 8192, "model": nil},
	}}, "")
	code, stdout, stderr := runCLI(t, s, "", "storage-options")
	if code != 0 {
		t.Fatalf("%s", stderr)
	}
	var out struct {
		Devices     []storage.Device `json:"devices"`
		PoolPresent bool             `json:"poolPresent"`
	}
	mustOK(t, json.Unmarshal([]byte(stdout), &out))
	if out.PoolPresent || len(out.Devices) != 1 || !out.Devices[0].Available || *out.Devices[0].Size != 8192 {
		t.Fatalf("%s", stdout)
	}
}

func planFixture(t *testing.T) (*Setup, *fakeRunner, string) {
	t.Helper()
	s, runner, root := newTestSetup(t)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if argv[0] == "zpool" || argv[0] == "zfs" {
			return Completed{ReturnCode: 1}, nil
		}
		return Completed{}, nil
	}
	return s, runner, filepath.Join(root, "first-start.json")
}

const planRequestBody = `{"storage":{"createPool":true,"devices":["/dev/vdb"],"topology":"single","wipeDevices":true}}`

func createPlan(t *testing.T, s *Setup, path, body string) (int, string, string) {
	t.Helper()
	return runCLI(t, s, body, "create-first-start-plan", "--config", path)
}

func TestPlanCreationPublishesPrivatePlanWhenDisksAreValid(t *testing.T) {
	s, runner, path := planFixture(t)
	root := filepath.Dir(path)
	sysDisk(t, s, root, unix.Mkdev(8, 16), "1", "8")
	s.Stat = func(string) (FileStat, error) { return FileStat{IsBlock: true, Rdev: unix.Mkdev(8, 16)}, nil }
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		switch {
		case hasInfix(argv, "lsblk"):
			return ok(`{"blockdevices":[{"path":"/dev/vdb","maj:min":"8:16","type":"disk","mountpoints":[null],"ro":false}]}`), nil
		case argv[0] == "zpool" || argv[0] == "zfs":
			return Completed{ReturnCode: 1}, nil
		case hasInfix(argv, "cat"):
			return ok("Filename Type Size Used Priority\n"), nil
		}
		return Completed{}, nil
	}
	body := strings.Replace(planRequestBody, "{", `{"pool":"box","algorithm":"aes-128-gcm",`, 1)
	code, stdout, stderr := createPlan(t, s, path, body)
	if code != 0 || !strings.Contains(stdout, `"pool": "box"`) {
		t.Fatalf("%d %s%s", code, stdout, stderr)
	}
	info, err := os.Stat(path)
	mustOK(t, err)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	choice, err := os.ReadFile(s.Cfg.StorageChoicePath)
	if err != nil || string(choice) != "NAS_STORAGE_BACKEND=zfs\nNAS_STORAGE_POOL=box\nNAS_STORAGE_VOLUME=box/nas\nNAS_STORAGE_CIPHER=aes-128-gcm\n" {
		t.Fatalf("%s, %v", choice, err)
	}
	saved, err := s.readConfigSource(path)
	mustOK(t, err)
	_, digest, err := s.setupPlan(saved, true)
	mustOK(t, err)
	var out firstStartStatus
	mustOK(t, json.Unmarshal([]byte(stdout), &out))
	if out.Status != "ready" || out.PlanDigest != digest.String() || out.Storage.Devices[0] != "/dev/vdb" || len(saved.Accounts) != 0 {
		t.Fatalf("%s", stdout)
	}
	if !*out.RequiresDestructiveConfirmation {
		t.Fatal("a new pool needs the destructive confirmation")
	}
	if published := readJSON(t, s.Cfg.FirstStartStatusPath); published["status"] != "ready" {
		t.Fatalf("%v", published)
	}
	if runner.findLine("nas-secrets") != nil {
		t.Fatal("plan creation never runs setup")
	}
	if !out.PlanReplaceable {
		t.Fatal("no run has started from the plan")
	}
	// Until a run starts, another storage choice replaces only the storage.
	saved.Accounts = []setupconfig.Account{{Username: "alice", Name: "Alice", Email: "a@example.test", Active: true, Groups: []string{"nas_users"}, Attributes: map[string]any{}}}
	writeJSON(t, path, saved)
	code, _, stderr = createPlan(t, s, path, strings.Replace(planRequestBody, `"wipeDevices":true`, `"wipeDevices":false`, 1))
	if code != 0 {
		t.Fatalf("%d %s", code, stderr)
	}
	replaced, err := s.readConfigSource(path)
	mustOK(t, err)
	if replaced.Storage.WipeDevices || len(replaced.Accounts) != 1 || replaced.Accounts[0].Username != "alice" {
		t.Fatalf("%+v", replaced)
	}
}

func TestDamagedPlanAndSymlinkAreNeverReplaced(t *testing.T) {
	s, _, path := planFixture(t)
	mustOK(t, os.WriteFile(path, []byte("preserve existing configuration"), 0o600))
	code, _, stderr := createPlan(t, s, path, planRequestBody)
	if code != 1 || !strings.Contains(stderr, "Unable to read") {
		t.Fatalf("%d %s", code, stderr)
	}
	if got, _ := os.ReadFile(path); string(got) != "preserve existing configuration" {
		t.Fatal("replaced")
	}
	mustOK(t, os.Remove(path))
	target := filepath.Join(filepath.Dir(path), "target")
	mustOK(t, os.Symlink(target, path))
	code, _, stderr = createPlan(t, s, path, planRequestBody)
	if code != 1 || !strings.Contains(stderr, "not a regular file") {
		t.Fatalf("%d %s", code, stderr)
	}
	if _, err := os.Stat(target); err == nil {
		t.Fatal("the symlink target must not be created")
	}
}

func TestStartedOrCompletedSetupBlocksPlanCreation(t *testing.T) {
	for _, name := range []string{"state", "journal"} {
		s, _, path := planFixture(t)
		target := map[string]string{"state": s.Cfg.StatePath, "journal": s.Cfg.JournalPath}[name]
		mustOK(t, os.WriteFile(target, []byte(`{"status":"running"}`), 0o600))
		code, _, stderr := createPlan(t, s, path, planRequestBody)
		if code != 1 || !strings.Contains(stderr, "already started") {
			t.Errorf("%s: %d %s", name, code, stderr)
		}
		if _, err := os.Stat(path); err == nil {
			t.Errorf("%s: no plan may be written", name)
		}
	}
}

func TestPlanRejectsUnsafeOrSecretFieldsBeforeWriting(t *testing.T) {
	for _, body := range []string{
		`{"storage":{"createPool":true,"devices":["/dev/vdb"],"topology":"single","wipeDevices":true},"password":"never persist me"}`,
		`{"storage":{"createPool":true,"devices":["/dev/vdb"],"topology":"single","wipeDevices":true},"configPath":"/etc/shadow"}`,
		`{"storage":{"createPool":true,"devices":["/dev/../etc/shadow"]}}`,
		`{"storage":{"createPool":true,"devices":["/dev/vdb","/dev/vdb"]}}`,
		`{"storage":{"createPool":true,"devices":["/dev/vdb"],"topology":"mirror"}}`,
		`{}`, `[]`, `{"storage":`, ``, `{"storage":{"createPool":true,"unknown":1}}`,
		`{"storage":{"createPool":"yes"}}`,
	} {
		s, _, path := planFixture(t)
		if code, _, _ := createPlan(t, s, path, body); code != 1 {
			t.Errorf("%.60s accepted (code %d)", body, code)
		}
		if _, err := os.Stat(path); err == nil {
			t.Errorf("%.60s wrote a plan", body)
		}
	}
	s, _, path := planFixture(t)
	if code, _, stderr := createPlan(t, s, path, strings.Repeat(" ", maxPlanInputBytes+1)); code != 1 || !strings.Contains(stderr, "size limit") {
		t.Fatalf("%d %s", code, stderr)
	}
}

func TestPlanCreationRequiresRootAndASafeDestination(t *testing.T) {
	s, _, path := planFixture(t)
	s.Euid = func() int { return 1000 }
	if code, _, stderr := createPlan(t, s, path, planRequestBody); code != 1 || !strings.Contains(stderr, "root") {
		t.Fatalf("%d %s", code, stderr)
	}
	s.Euid = func() int { return 0 }
	link := filepath.Join(filepath.Dir(path), "link")
	mustOK(t, os.Symlink(t.TempDir(), link))
	for _, destination := range []string{"relative.json", filepath.Join(link, "first-start.json"), filepath.Dir(path) + "/../first-start.json"} {
		if code, _, stderr := createPlan(t, s, destination, planRequestBody); code != 1 || !strings.Contains(stderr, "no symlink parents") {
			t.Errorf("%s: %d %s", destination, code, stderr)
		}
	}
}

func TestDiskRejectionCannotPublishAPlan(t *testing.T) {
	s, runner, path := planFixture(t)
	s.Stat = func(string) (FileStat, error) { return FileStat{IsBlock: true, Rdev: unix.Mkdev(8, 16)}, nil }
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		switch {
		case hasInfix(argv, "lsblk"):
			return ok(`{"blockdevices":[{"path":"/dev/vdb","maj:min":"8:16","type":"disk","mountpoints":["/data"]}]}`), nil
		case argv[0] == "zpool":
			return Completed{ReturnCode: 1}, nil
		case hasInfix(argv, "cat"):
			return ok("Filename Type Size Used Priority\n"), nil
		}
		return Completed{}, nil
	}
	code, _, stderr := createPlan(t, s, path, planRequestBody)
	if code != 1 || !strings.Contains(stderr, "in use") {
		t.Fatalf("%d %s", code, stderr)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a rejected disk must not publish a plan")
	}
}

func TestAStorageChoiceThatCannotWorkIsRefused(t *testing.T) {
	for field, reason := range map[string]string{
		`"pool":"mirror1"`: "name of a pool", `"pool":"a b"`: "name of a pool", `"pool":"-x"`: "name of a pool",
		`"dataset":"other/nas"`: "dataset of the NAS", `"dataset":"tank"`: "dataset of the NAS", `"dataset":"tank/$x"`: "dataset of the NAS",
		`"algorithm":"rot13"`: "cipher", `"backend":"ntfs"`: "file system",
	} {
		s, _, path := planFixture(t)
		code, _, stderr := createPlan(t, s, path, strings.Replace(planRequestBody, "{", "{"+field+",", 1))
		if _, err := os.Stat(s.Cfg.StorageChoicePath); code == 0 || !strings.Contains(stderr, reason) || err == nil {
			t.Errorf("%s: %d %s", field, code, stderr)
		}
	}
}

func containsAny(items []any, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

// foreignPool has a pool on the disks that nobody imported.
func foreignPool(imported *bool) func([]string, RunOpts, string) (Completed, error) {
	return func(argv []string, _ RunOpts, _ string) (Completed, error) {
		command := strings.Join(argv, " ")
		switch {
		case strings.HasSuffix(command, " zpool import"):
			return Completed{Stdout: "   pool: tank\n  state: ONLINE\n"}, nil
		case strings.Contains(command, "zpool import"):
			*imported = !strings.Contains(command, "readonly=on")
		case strings.Contains(command, "zpool list") && !*imported:
			return Completed{ReturnCode: 1, Stderr: "no such pool"}, nil
		case strings.Contains(command, "readonly tank"):
			return Completed{Stdout: "off\n"}, nil
		case strings.Contains(command, "zfs list"):
			return Completed{Stdout: "filesystem\t5\t/mnt/tank/media\toff\tnone\ttank/media\n"}, nil
		case strings.Contains(command, "lsblk"):
			return Completed{Stdout: `{"blockdevices":[{"path":"/dev/vdb","maj:min":"8:16","type":"disk","mountpoints":[null]}]}`}, nil
		case strings.Contains(command, "/proc/swaps"):
			return Completed{Stdout: "Filename Type Size Used Priority\n"}, nil
		}
		return Completed{}, nil
	}
}

func TestAnExistingPoolIsInspectedAndImported(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	imported := false
	runner.handler = foreignPool(&imported)
	code, stdout, stderr := runCLI(t, s, "", "storage-options")
	if code != 0 || !strings.Contains(stdout, `"poolPresent": false`) || !strings.Contains(stdout, `"name": "tank"`) {
		t.Fatalf("%s%s", stdout, stderr)
	}
	code, stdout, stderr = runCLI(t, s, "", "inspect-pool")
	if code != 0 || !strings.Contains(stdout, `"name": "tank/media"`) || imported {
		t.Fatalf("%s%s", stdout, stderr)
	}
	code, stdout, stderr = runCLI(t, s, "", "import-pool", "--pool=tank", "--dataset=tank/box")
	if choice, err := os.ReadFile(s.Cfg.StorageChoicePath); err != nil || !strings.Contains(string(choice), "NAS_STORAGE_VOLUME=tank/box\n") {
		t.Fatalf("%s, %v", choice, err)
	}
	if code != 0 || !strings.Contains(stdout, `"poolPresent": true`) || !imported {
		t.Fatalf("%s%s", stdout, stderr)
	}
	for _, line := range runner.lines() {
		if strings.Contains(line, "zpool import -N tank") && strings.Contains(line, " -f") {
			t.Fatalf("forced: %s", line)
		}
	}
	if code, _, stderr = runCLI(t, s, "", "inspect-pool"); code == 0 || !strings.Contains(stderr, "already imported") {
		t.Fatalf("%s", stderr)
	}
}

func TestAStartedSetupTouchesNoOtherPool(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	imported := false
	runner.handler = foreignPool(&imported)
	writeJSON(t, s.Cfg.JournalPath, journalDocument("manual-recovery-required", "storage"))
	for _, command := range []string{"inspect-pool", "import-pool"} {
		if code, _, stderr := runCLI(t, s, "", command); code == 0 || !strings.Contains(stderr, "already started") {
			t.Errorf("%s: %s", command, stderr)
		}
	}
	if runner.findLine("zpool import") != nil {
		t.Error("the pool was imported")
	}
}
