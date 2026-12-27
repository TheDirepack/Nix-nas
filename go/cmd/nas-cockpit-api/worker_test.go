package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/audit"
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
	err := execute(app, &out, name, request)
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
		"first-start-reconcile": reconcilePayload{""},
		"services-set":          modePayload{"demo", "maybe"}, "services-split": splitPayload{"stale"},
		"services-update":  modePayload{"demo", "always"},
		"services-replace": replacePayload{revision: strings.Repeat("a", 64), application: "../etc", content: "{}"},
		"services-review":  replacePayload{revision: "stale", content: "{}"},
		"disks-change":     disksPayload{`{"command":"destroy"}`},
		"disks-stop-test":  diskPayload{"/dev/disk/by-id/a;b"},
		"agents-set":       agentsPayload{"stale", `{"schemaVersion":1,"agents":{"../x":{}}}`},
		"agents-answer":    answerPayload{"../x", true},
		"services-remove":  removePayload{revision: strings.Repeat("a", 64)},
		"preset-review":    presetPayload{source: "/etc/shadow"},
		"preset-install":   presetPayload{source: "immich", reviewed: "stale"},
	} {
		if _, err := runExecute(t, app, name, request); err == nil {
			t.Errorf("%s accepted", name)
		}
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

func TestTheAuditLogSaysWhatChangedAndNotTheDocument(t *testing.T) {
	for name, wanted := range map[string]bool{"overview": false, "disks-review": false, "services-review": false, "services-set": true, "database-copy": true, "update-keep": true,
		"agents": false, "agents-set": true, "agents-answer": true,
		"presets": false, "preset-review": false, "preset-install": true} {
		if changes(name) != wanted {
			t.Errorf("%s: %t", name, !wanted)
		}
	}
	app, _ := testApp(t, nil)
	for text, request := range map[string]payload{
		"demo off": modePayload{"demo", "off"}, "zfs": jobActionPayload{"zfs"}, "apply": operationPayload{"apply"},
		"demo": replacePayload{application: "demo", content: "password: x"}, "old": removePayload{application: "old"},
		"add tank /dev/disk/by-id/a": disksPayload{`{"action":"add","pool":"tank","disks":["/dev/disk/by-id/a"]}`},
		"":                           disksPayload{`[]`}, "/dev/a": diskPayload{"/dev/a"},
		"approve x": answerPayload{"x", true}, "deny x": answerPayload{"x", false},
		"a file": presetPayload{text: "password: x"}, "https://example.org/a": presetPayload{source: "https://example.org/a?token=x"},
		"immich": presetPayload{source: "immich"},
	} {
		if got := target(app, request); got != text {
			t.Errorf("%q, not %q", got, text)
		}
	}
	uncertain := &cockpitapi.UncertainError{Message: "x"}
	if outcome("action", nil) != audit.Started || outcome("services-set", nil) != audit.Done ||
		outcome("services-set", uncertain) != audit.Unknown || outcome("action", errors.New("x")) != audit.Failed {
		t.Error("wrong outcome")
	}
}
