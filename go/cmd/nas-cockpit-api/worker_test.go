package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

func testApp(t *testing.T, responses map[string]nascommon.CommandResult) (*cockpitapi.App, *[][]string) {
	t.Helper()
	cfg := cockpitapi.ConfigFromLookup(func(string) (string, bool) { return "", false })
	cfg.ConfigDir = t.TempDir()
	cfg.JobsDir = filepath.Join(t.TempDir(), "jobs")
	app := cockpitapi.New(cfg)
	var calls [][]string
	app.Runner = func(argv []string, _ nascommon.RunOptions) (nascommon.CommandResult, error) {
		calls = append(calls, argv)
		result, ok := responses[argv[0]]
		if !ok {
			return nascommon.CommandResult{}, errors.New("unexpected " + argv[0])
		}
		return result, nil
	}
	return app, &calls
}

func runExecute(t *testing.T, app *cockpitapi.App, name string, request payload) (map[string]any, error) {
	t.Helper()
	var out bytes.Buffer
	workerOutput = &out
	t.Cleanup(func() { workerOutput = os.Stdout })
	err := execute(app, name, request)
	var value map[string]any
	if err == nil {
		if jerr := json.Unmarshal(out.Bytes(), &value); jerr != nil {
			t.Fatalf("output %q: %v", out.String(), jerr)
		}
	}
	return value, err
}

func TestExecuteSourceControlPrintsTypedResult(t *testing.T) {
	app, calls := testApp(t, map[string]nascommon.CommandResult{"git": {Stdout: "## main\n"}})
	got, err := runExecute(t, app, "source-control", operationPayload{"status"})
	if err != nil || got["ok"] != true || got["stdout"] != "## main\n" || len(*calls) != 1 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestExecuteRejectsUnvalidatedValuesEvenIfTheDispatcherLetsThemThrough(t *testing.T) {
	app, calls := testApp(t, nil)
	for name, request := range map[string]payload{
		"source-control": operationPayload{"pull"}, "update-control": operationPayload{"reset"},
		"action": jobActionPayload{"x;y"}, "first-start-job-status": jobPayload{"../etc"},
		"managed-service": servicePayload{"BAD", "always"}, "first-start-reconcile": reconcilePayload{""},
	} {
		if _, err := runExecute(t, app, name, request); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := runExecute(t, app, "managed-service", servicePayload{"demo", "sometimes"}); err == nil {
		t.Error("bad mode accepted")
	}
	if _, err := runExecute(t, app, "overview", operationPayload{"status"}); err == nil {
		t.Error("mismatched payload accepted")
	}
	if len(*calls) != 0 {
		t.Fatalf("rejected request reached a command: %v", *calls)
	}
}

func TestExecuteFirstStartJobStatusAndAction(t *testing.T) {
	app, _ := testApp(t, map[string]nascommon.CommandResult{
		"nas-managed-services-control": {Stdout: `{"services":[]}`},
	})
	got, err := runExecute(t, app, "first-start-job-status", jobPayload{strings.Repeat("a", 24)})
	if err != nil || got["status"] != "pending" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := runExecute(t, app, "action", jobActionPayload{"snapshot"}); err == nil || !strings.Contains(err.Error(), "Unknown action") {
		t.Fatalf("%v", err)
	}
}

func TestExecuteFirstStartValidatesBeforeAnyCommand(t *testing.T) {
	app, calls := testApp(t, nil)
	_, err := runExecute(t, app, "first-start", firstStartPayload{
		Password: "keepass fixture passphrase", Administrator: json.RawMessage(`{"username":"akadmin","name":"n","email":"a@b.test","password":"admin-password"}`),
		PlanDigest: strings.Repeat("a", 64), Devices: []string{}, EncryptStorage: true,
	})
	if err == nil || !strings.Contains(err.Error(), "reserved bootstrap") || len(*calls) != 0 {
		t.Fatalf("%v %v", err, *calls)
	}
	if strings.Contains(err.Error(), "admin-password") {
		t.Fatal("secret reflected")
	}
}

func TestExecuteOperationsReportsLockSnapshot(t *testing.T) {
	app, _ := testApp(t, map[string]nascommon.CommandResult{
		"nas-managed-services-control": {Stdout: `{"services":[]}`},
	})
	got, err := runExecute(t, app, "operations", emptyPayload{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["conflictsByAction"].(map[string]any)["protected-restart"]; !ok {
		t.Fatalf("%v", got)
	}
}
