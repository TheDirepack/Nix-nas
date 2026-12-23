package cockpitapi

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

func action(t *testing.T, name string) ActionName {
	t.Helper()
	value, err := NewActionName(name)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestUnknownActionFailsBeforeAnySubprocessBeyondStatus(t *testing.T) {
	env := newTestEnv(t)
	env.managed()
	for _, name := range []string{"reboot", "missing"} {
		_, err := env.app.RunAction(action(t, name))
		wantError(t, err, "Unknown action")
	}
	if len(env.host.callsFor("systemctl")) != 0 {
		t.Fatal("systemctl reached for an unknown action")
	}
}

func TestV2JobsAreStartedThroughTheCompiledOwnerUnit(t *testing.T) {
	env := newTestEnv(t)
	env.managed(jobRow("snapshot", "nas-zfs-manual-snapshot.service"))
	env.host.on([]string{"systemctl", "start"}, ok("started"), nil)
	if jobs := env.app.managedServicesStatus().Jobs(); len(jobs) != 1 || jobs[0].ID.String() != "snapshot" {
		t.Fatalf("jobs %v", jobs)
	}
	result, err := env.app.RunAction(action(t, "snapshot"))
	if err != nil || !result.OK {
		t.Fatalf("%v %v", result, err)
	}
	starts := env.host.callsFor("systemctl", "start")
	if len(starts) != 1 || !reflect.DeepEqual(starts[0].argv, []string{"systemctl", "start", "nas-zfs-manual-snapshot.service"}) ||
		starts[0].opts.Timeout != 21600*time.Second {
		t.Fatalf("start %v", starts)
	}
	commands := result.Commands[0]
	if commands.Stdout != "started" || commands.ReturnCode != 0 || result.Action != "snapshot" {
		t.Fatalf("command record %v", commands)
	}
}

func TestApplianceJobsNeedNoDesiredState(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"systemctl", "start"}, ok(""), nil)
	if _, err := env.app.RunAction(action(t, "backups")); err != nil {
		t.Fatal(err)
	}
	starts := env.host.callsFor("systemctl", "start")
	if len(starts) != 1 || starts[0].argv[2] != "restic-backups-nas-boot-system.service" {
		t.Fatalf("starts %v", starts)
	}
	if len(env.host.callsFor("nas-managed-services-control")) != 0 {
		t.Fatal("a job of the appliance asked for the V2 state")
	}
}

func TestHostActionAdmitsWithoutHoldingTheWorkerLockAndReportsFailure(t *testing.T) {
	env := newTestEnv(t)
	var admitted []string
	env.app.ReserveOperation = func(action string, classes []string) (oplock.OperationReservation, error) {
		admitted = append([]string{action}, classes...)
		return oplock.OperationReservation{}, &oplock.OperationBusyError{Message: "busy"}
	}
	env.app.WithOperation = func(string, []string, func(oplock.ActiveOperation) error) error {
		t.Fatal("protected-restart held the worker lock")
		return nil
	}
	_, err := env.app.RunAction(action(t, "protected-restart"))
	wantError(t, err, "busy")
	if !reflect.DeepEqual(admitted, []string{"protected-restart", "identity", "runtime"}) || len(env.host.callsFor("systemctl")) != 0 {
		t.Fatalf("admission %v, calls %v", admitted, env.host.calls)
	}
	env.app.ReserveOperation = func(string, []string) (oplock.OperationReservation, error) { return oplock.OperationReservation{}, nil }
	env.host.on([]string{"systemctl", "start"}, nascommon.CommandResult{ReturnCode: 1, Stderr: "failed"}, nil)
	_, err = env.app.RunAction(action(t, "protected-restart"))
	wantError(t, err, "Operation failed")
	starts := env.host.callsFor("systemctl", "start")
	if len(starts) != 1 || starts[0].argv[2] != "nas-protected-restart.service" || starts[0].opts.Timeout != 300*time.Second {
		t.Fatalf("starts %v", starts)
	}
}

func setService(t *testing.T, env *testEnv, id, mode string) (json.RawMessage, error) {
	t.Helper()
	service, err := NewServiceID(id)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewServiceMode(mode)
	if err != nil {
		t.Fatal(err)
	}
	return env.app.SetManagedService(service, m)
}

func TestSetManagedServicePropagatesCoordination(t *testing.T) {
	env := newTestEnv(t)
	var lockArgs []string
	env.app.WithOperation = func(action string, classes []string, fn func(oplock.ActiveOperation) error) error {
		lockArgs = append([]string{action}, classes...)
		return fn(oplock.ActiveOperation{CoordinationToken: "coord-token"})
	}
	env.host.on([]string{"nas-v2", "apply-budget"}, ok(`{"transactionSeconds":1204}`), nil)
	env.host.on([]string{"nas-managed-services-control", "set"}, ok(`{"ok":true}`+"\n"), nil)
	result, err := setService(t, env, "grafana", "on-demand")
	if err != nil || decode2(t, result)["ok"] != true {
		t.Fatalf("%s %v", result, err)
	}
	if !reflect.DeepEqual(lockArgs, []string{"managed-service-policy", "runtime"}) {
		t.Fatalf("lock %v", lockArgs)
	}
	set := env.host.callsFor("nas-managed-services-control", "set")[0]
	if !reflect.DeepEqual(set.argv, []string{"nas-managed-services-control", "set", "grafana", "on-demand"}) ||
		set.opts.Env["NAS_OPERATION_COORDINATION_TOKEN"] != "coord-token" || set.opts.Timeout != 1264*time.Second {
		t.Fatalf("set %+v", set)
	}
	budget := env.host.callsFor("nas-v2", "apply-budget")[0]
	if !reflect.DeepEqual(budget.argv, []string{"nas-v2", "apply-budget", "--desired", "/var/lib/nas-control/services.yaml", "--state", "/run/nas-control/systemd-reconciled.json"}) {
		t.Fatalf("budget %v", budget.argv)
	}
}

func TestSetManagedServiceRejectsNonObjectOutputAndReportsFailures(t *testing.T) {
	for _, stdout := range []string{"[]", "{", "null", ""} {
		env := newTestEnv(t)
		env.host.on([]string{"nas-v2"}, ok(`{"transactionSeconds":1}`), nil)
		env.host.on([]string{"nas-managed-services-control", "set"}, ok(stdout), nil)
		_, err := setService(t, env, "demo", "off")
		wantError(t, err, "invalid JSON")
	}
	env := newTestEnv(t)
	env.app.WithOperation = func(string, []string, func(oplock.ActiveOperation) error) error {
		return &oplock.OperationBusyError{Message: "busy"}
	}
	_, err := setService(t, env, "demo", "off")
	wantError(t, err, "busy")
	env = newTestEnv(t)
	env.host.on([]string{"nas-v2"}, nascommon.CommandResult{ReturnCode: 1}, nil)
	env.host.on([]string{"nas-managed-services-control", "set"}, nascommon.CommandResult{ReturnCode: 2}, nil)
	_, err = setService(t, env, "demo", "off")
	wantError(t, err, "Operation failed")
}

func TestManagedApplyTimeoutFallsBackWhenTheBudgetIsUnavailable(t *testing.T) {
	for name, result := range map[string]nascommon.CommandResult{
		"nonzero": {ReturnCode: 1}, "invalid": ok("{"), "missing key": ok("{}"), "bool": ok(`{"transactionSeconds":true}`),
		"string": ok(`{"transactionSeconds":"x"}`), "float": ok(`{"transactionSeconds":1.5}`), "negative": ok(`{"transactionSeconds":-5}`),
	} {
		env := newTestEnv(t)
		env.host.on([]string{"nas-v2"}, result, nil)
		if got := env.app.managedApplyTimeout(); got != 330 {
			t.Fatalf("%s: %d", name, got)
		}
	}
	env := newTestEnv(t)
	env.host.on([]string{"nas-v2"}, nascommon.CommandResult{}, errors.New("missing"))
	if got := env.app.managedApplyTimeout(); got != 330 {
		t.Fatal(got)
	}
}

func sourceOp(t *testing.T, name string) SourceOperation {
	t.Helper()
	op, err := NewSourceOperation(name)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func updateOp(t *testing.T, name string) UpdateOperation {
	t.Helper()
	op, err := NewUpdateOperation(name)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func TestSourceControlReadOperations(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"git"}, ok("ok"), nil)
	for _, operation := range []string{"status", "diff", "log"} {
		result, err := env.app.SourceControl(sourceOp(t, operation))
		if err != nil || !result.OK || result.Stdout != "ok" {
			t.Fatalf("%s: %v %v", operation, result, err)
		}
	}
	calls := env.host.callsFor("git")
	hardened := []string{
		"git", "--no-optional-locks",
		"-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
		"-c", "core.pager=cat", "-c", "log.showSignature=false",
		"-C", env.app.Cfg.ConfigDir,
	}
	if len(calls) != 3 || !reflect.DeepEqual(calls[0].argv[:len(hardened)], hardened) {
		t.Fatalf("calls %v", calls)
	}
	if calls[0].opts.Env["GIT_CONFIG_NOSYSTEM"] != "1" || calls[0].opts.Env["GIT_CONFIG_GLOBAL"] != "/dev/null" ||
		calls[0].opts.Env["GIT_TERMINAL_PROMPT"] != "0" {
		t.Fatalf("git environment was not hardened: %v", calls[0].opts.Env)
	}
	env.app.Cfg.ConfigDir = "/definitely/missing"
	_, err := env.app.SourceControl(sourceOp(t, "status"))
	wantError(t, err, "does not exist")
	env.app.Cfg.ConfigDir = filepath.Join(env.root, "config")
	env.host.on([]string{"git"}, nascommon.CommandResult{ReturnCode: 128, Stderr: "fatal"}, nil)
	result, _ := env.app.SourceControl(sourceOp(t, "status"))
	if result.OK || result.ReturnCode != 128 {
		t.Fatalf("failed git: %v", result)
	}
}

func TestUpdateControlStartsGuardedUnits(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"systemctl", "start"}, ok("ok"), nil)
	result, err := env.app.UpdateControl(updateOp(t, "preview"))
	if err != nil || result.Unit != "nas-update-preview.service" || !result.OK {
		t.Fatalf("%v %v", result, err)
	}
	starts := env.host.callsFor("systemctl", "start")
	if !reflect.DeepEqual(starts[0].argv, []string{"systemctl", "start", "--no-block", "nas-update-preview.service"}) || starts[0].opts.Timeout != 60*time.Second {
		t.Fatalf("start %+v", starts[0])
	}
	env.host.on([]string{"nas-update"}, ok(`{"applyBlockers":[]}`), nil)
	result, err = env.app.UpdateControl(updateOp(t, "apply"))
	if err != nil || result.Unit != "nas-update-apply.service" {
		t.Fatalf("%v %v", result, err)
	}
	env.app.Cfg.ConfigDir = "/definitely/missing"
	_, err = env.app.UpdateControl(updateOp(t, "preview"))
	wantError(t, err, "does not exist")
	env.app.Cfg.ConfigDir = filepath.Join(env.root, "config")
	env.host.on([]string{"systemctl", "start"}, nascommon.CommandResult{ReturnCode: 1, Stderr: "failed"}, nil)
	_, err = env.app.UpdateControl(updateOp(t, "sync"))
	wantError(t, err, "Operation failed")
}

func TestUpdateApplyIsRefusedWhenNasUpdateReportsABlocker(t *testing.T) {
	blocker := `{"code":"external-probe-unconfigured","message":"Applying an update requires an independent management probe."}`
	for status, want := range map[string]string{
		`{"applyBlockers":[` + blocker + `]}`:              "requires an independent management probe",
		`{"applyBlockers":[{"code":"c"},{"message":"m"}]}`: "c; m",
		`{"applyBlockers":[{}]}`:                           "unknown blocker",
		`{"ok":false,"error":"nas-update failed"}`:         "status is unavailable (nas-update failed)",
		`{"ok":true}`:                "status is unavailable (status did not report apply admission)",
		`{"applyBlockers":["text"]}`: "status is unavailable",
	} {
		env := newTestEnv(t)
		env.host.on([]string{"nas-update"}, ok(status), nil)
		env.host.on([]string{"systemctl", "start"}, ok(""), nil)
		_, err := env.app.UpdateControl(updateOp(t, "apply"))
		wantError(t, err, want)
		if len(env.host.callsFor("systemctl", "start")) != 0 {
			t.Fatalf("%s: unit started despite refusal", status)
		}
	}
	env := newTestEnv(t)
	env.host.on([]string{"nas-update"}, ok(`{"applyBlockers":[`+blocker+`]}`), nil)
	env.host.on([]string{"systemctl", "start"}, ok(""), nil)
	result, err := env.app.UpdateControl(updateOp(t, "sync"))
	if err != nil || result.Unit != "nas-update-sync.service" || len(env.host.callsFor("nas-update")) != 0 {
		t.Fatalf("sync consulted apply admission: %v %v", result, err)
	}
}

func TestReconcileFirstStartParsesObjectAndErrors(t *testing.T) {
	for _, test := range []struct {
		result  nascommon.CommandResult
		wantErr string
	}{
		{ok(`{"ok":true}`), ""},
		{ok("[]"), "invalid recovery JSON"},
		{ok("{"), "invalid recovery JSON"},
		{nascommon.CommandResult{ReturnCode: 2, Stderr: "bad"}, "Operation failed"},
	} {
		env := newTestEnv(t)
		env.host.on([]string{"nas-setup", "reconcile-first-run"}, test.result, nil)
		note, _ := NewNote("fixed")
		got, err := env.app.ReconcileFirstStart(note)
		if test.wantErr != "" {
			wantError(t, err, test.wantErr)
			continue
		}
		if err != nil || decode2(t, got)["ok"] != true {
			t.Fatalf("%s %v", got, err)
		}
		argv := env.host.callsFor("nas-setup")[0].argv
		if !reflect.DeepEqual(argv, []string{"nas-setup", "reconcile-first-run", "--note", "fixed"}) {
			t.Fatalf("argv %v", argv)
		}
	}
	env := newTestEnv(t)
	env.host.on([]string{"nas-setup"}, nascommon.CommandResult{ReturnCode: 2, Stderr: "bad"}, nil)
	note, _ := NewNote("note")
	if _, err := env.app.ReconcileFirstStart(note); err == nil || strings.Contains(strings.Join(env.host.logged(), ""), "--note") {
		t.Fatalf("the note must not be logged: %v %v", err, env.host.logged())
	}
}

func TestRebootRequiresCompletedSetupAndMatchingJob(t *testing.T) {
	env := newTestEnv(t)
	job := jobID("a")
	env.host.on([]string{"systemctl", "reboot"}, ok(""), nil)
	_, err := env.app.reboot(jobReboot(JobAuthority{job}))
	wantError(t, err, "after first-start setup completes")
	_, err = env.app.reboot(completedReboot())
	if errorStatus(err) != 401 {
		t.Fatalf("completed authority without durable state: %v", err)
	}

	if err := os.WriteFile(env.app.Cfg.SetupState, []byte(`{"status":"complete","planDigest":"`+repeat("c", 64)+`","completedAt":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env.writeJob(t, job.String(), "running")
	_, err = env.app.reboot(jobReboot(JobAuthority{job}))
	wantError(t, err, "completed first-start job")
	if len(env.host.callsFor("systemctl")) != 0 {
		t.Fatal("rebooted without a completed job")
	}
	env.writeJob(t, job.String(), "complete")
	result, err := env.app.reboot(jobReboot(JobAuthority{job}))
	if err != nil || !result.Rebooting {
		t.Fatalf("%v %v", result, err)
	}
	if reboot := env.host.callsFor("systemctl", "reboot"); len(reboot) != 1 || reboot[0].opts.Timeout != 30*time.Second {
		t.Fatalf("reboot %v", reboot)
	}
	if _, err := env.app.reboot(completedReboot()); err != nil {
		t.Fatal(err)
	}
}

func TestRebootReportsSystemdFailure(t *testing.T) {
	env := newTestEnv(t)
	job := jobID("b")
	if err := os.WriteFile(env.app.Cfg.SetupState, []byte(`{"status":"complete-unverified","planDigest":"`+repeat("c", 64)+`","completedAt":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env.writeJob(t, job.String(), "complete-unverified")
	env.host.on([]string{"systemctl", "reboot"}, nascommon.CommandResult{ReturnCode: 1}, nil)
	_, err := env.app.reboot(jobReboot(JobAuthority{job}))
	wantError(t, err, "Unable to schedule")
}

func TestFirstStartWorkerLiveChecksTheExactTransientUnit(t *testing.T) {
	job := repeat("a", 24)
	unit := "nas-first-start-" + job + ".service"
	for _, test := range []struct {
		load, active string
		want         bool
	}{
		{"loaded", "active", true}, {"loaded", "activating", true}, {"loaded", "deactivating", true},
		{"loaded", "inactive", false}, {"loaded", "failed", false}, {"not-found", "inactive", false},
	} {
		env := newTestEnv(t)
		env.host.on([]string{"systemctl", "show"}, ok("Id="+unit+"\nLoadState="+test.load+"\nActiveState="+test.active+"\n"), nil)
		live, err := env.app.firstStartWorkerLive(jobID("a"))
		if err != nil || live != test.want {
			t.Fatalf("%v: %v %v", test, live, err)
		}
		query := env.host.callsFor("systemctl")[0]
		if !reflect.DeepEqual(query.argv, []string{"systemctl", "show", "--property=Id,LoadState,ActiveState", unit}) || query.opts.Timeout != 10*time.Second {
			t.Fatalf("query %+v", query)
		}
	}
}

func TestFirstStartWorkerQueryFailuresKeepTheClaim(t *testing.T) {
	job := repeat("a", 24)
	unit := "nas-first-start-" + job + ".service"
	for name, result := range map[string]nascommon.CommandResult{
		"bus denied":      {ReturnCode: 1, Stderr: "Failed to connect to system scope bus via local transport: Permission denied"},
		"access denied":   {ReturnCode: 1, Stderr: "Failed to get properties: Access denied"},
		"nonzero show":    {ReturnCode: 1, Stdout: "Id=" + unit + "\nLoadState=not-found\nActiveState=inactive\n"},
		"not found":       {ReturnCode: 4, Stderr: "Unit could not be found."},
		"timeout":         {ReturnCode: 124, Stderr: "Command timed out"},
		"empty":           ok(""),
		"error load":      ok("Id=" + unit + "\nLoadState=error\nActiveState=unknown\n"),
		"active unloaded": ok("Id=" + unit + "\nLoadState=not-found\nActiveState=active\n"),
		"active error":    ok("Id=" + unit + "\nLoadState=error\nActiveState=active\n"),
		"active empty":    ok("Id=" + unit + "\nLoadState=\nActiveState=active\n"),
	} {
		env := newTestEnv(t)
		env.host.on([]string{"systemctl", "show"}, result, nil)
		_, err := env.app.firstStartWorkerLive(jobID("a"))
		if errorStatus(err) != 503 || err == nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(env.host.calls) != 1 {
			t.Fatalf("%s: a fallback query proved absence: %v", name, env.host.calls)
		}
	}
	env := newTestEnv(t)
	env.host.on([]string{"systemctl", "show"}, nascommon.CommandResult{}, errors.New("systemd unavailable"))
	if _, err := env.app.firstStartWorkerLive(jobID("a")); errorStatus(err) != 503 {
		t.Fatal(err)
	}
}

func TestStorageHostUnitsActiveUsesOneListUnitsSnapshot(t *testing.T) {
	command := []string{"systemctl", "list-units", "--plain", "--no-legend", "--no-pager", "nas-storage-host-*.service"}
	for _, state := range []string{"inactive dead start", "activating start", "active running", "reloading reload", "deactivating stop"} {
		env := newTestEnv(t)
		env.host.on(command, ok("nas-storage-host-deadbeef.service loaded "+state+"\n"), nil)
		active, err := env.app.storageHostUnitsActive()
		if err != nil || !active {
			t.Fatalf("%s: %v %v", state, active, err)
		}
		if len(env.host.calls) != 1 || !reflect.DeepEqual(env.host.calls[0].argv, command) || env.host.calls[0].opts.Timeout != 10*time.Second {
			t.Fatalf("%s: calls %v", state, env.host.calls)
		}
	}
	env := newTestEnv(t)
	env.host.on(command, ok(""), nil)
	if active, err := env.app.storageHostUnitsActive(); err != nil || active || len(env.host.calls) != 1 {
		t.Fatalf("empty snapshot: %v %v %v", active, err, env.host.calls)
	}
	for name, result := range map[string]error{"nonzero": nil, "oserror": errors.New("bus unavailable")} {
		env = newTestEnv(t)
		if result == nil {
			env.host.on(command, nascommon.CommandResult{ReturnCode: 1}, nil)
		} else {
			env.host.on(command, nascommon.CommandResult{}, result)
		}
		_, err := env.app.storageHostUnitsActive()
		if err == nil || errorStatus(err) != 503 || !strings.Contains(err.Error(), "storage-host work is still active") || len(env.host.calls) != 1 {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func realLock(t *testing.T, env *testEnv) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "operations")
	if err := os.Mkdir(root, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o770); err != nil {
		t.Fatal(err)
	}
	previous := oplock.OperationRoot
	oplock.OperationRoot = root
	t.Cleanup(func() { oplock.OperationRoot = previous })
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "1")
	t.Setenv(oplock.CoordinationTokenEnv, "")
	_ = os.Unsetenv(oplock.CoordinationTokenEnv)
	env.app.ReserveOperation = oplock.ReserveOperation
	env.app.OperationState = oplock.OperationState
}

func TestProtectedRestartIsRefusedBeforeTheUnitStartsWhenAnotherOperationHoldsTheLock(t *testing.T) {
	env := newTestEnv(t)
	realLock(t, env)
	held, err := oplock.Acquire("state-restore", []string{"appliance"}, oplock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	env.host.on([]string{"systemctl", "start"}, ok(""), nil)
	_ = os.Unsetenv(oplock.CoordinationTokenEnv)
	_, err = env.app.RunAction(action(t, "protected-restart"))
	wantError(t, err, "Another privileged operation conflicts with protected-restart")
	if len(env.host.callsFor("systemctl")) != 0 {
		t.Fatal("unit started despite the conflict")
	}
}

func TestProtectedRestartCallerDoesNotHoldOrPublishACoordinationToken(t *testing.T) {
	env := newTestEnv(t)
	realLock(t, env)
	var observed oplock.State
	var token string
	env.app.Runner = func(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error) {
		observed, _ = oplock.OperationState()
		token = os.Getenv(oplock.CoordinationTokenEnv) + opts.Env[oplock.CoordinationTokenEnv]
		return ok("ok"), nil
	}
	result, err := env.app.RunAction(action(t, "protected-restart"))
	if err != nil || !result.OK {
		t.Fatalf("%v %v", result, err)
	}
	if token != "" || len(observed.BusyClasses) != 0 || len(observed.Active) != 0 {
		t.Fatalf("token %q, state %+v: the systemd worker, not the API, owns the lock", token, observed)
	}
}
