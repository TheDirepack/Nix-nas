package main

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/cockpitapi"
)

type unreadableInput struct{ t *testing.T }

func (in unreadableInput) Read([]byte) (int, error) {
	in.t.Fatal("dispatcher read stdin before admission")
	return 0, io.EOF
}

type workerFunc func(string, payload) error

func (f workerFunc) run(name string, request payload) error { return f(name, request) }

func TestCLIRejectsBeforeDispatch(t *testing.T) {
	for _, test := range []struct {
		args []string
		uid  int
		code int
		want string
	}{
		{[]string{"overview"}, 1000, 1, "requires Cockpit superuser escalation"},
		{[]string{"action", "--", "--help"}, 1000, 1, "requires Cockpit superuser escalation"},
		{nil, 0, 2, "usage:"},
		{[]string{"feature", "ai", "always"}, 0, 2, "usage:"},
		{[]string{"--fuzz-;$(touch marker)"}, 0, 2, "usage:"},
		{[]string{"overview", "extra"}, 0, 2, "incorrect number"},
		{[]string{"source-control", "--extra"}, 0, 2, "unexpected option"},
		{[]string{"serve", "--port", "8080"}, 0, 2, "expected --socket-path"},
		{[]string{"first-start-job-status", "../job"}, 0, 1, "Invalid first-start job identifier"},
		{[]string{"action", "systemctl; reboot"}, 0, 1, "invalid V2 job identifier"},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			code := cli(test.args, test.uid, unreadableInput{t}, io.Discard, &stderr, workerFunc(func(string, payload) error {
				t.Fatal("rejected request reached the worker")
				return nil
			}))
			if code != test.code || !strings.Contains(stderr.String(), test.want) {
				t.Fatalf("exit %d, stderr %q", code, stderr.String())
			}
		})
	}
}

func TestCLIHelpWithoutRoot(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"serve", "-h"}, {"action", "--help"}} {
		var stdout, stderr bytes.Buffer
		code := cli(args, 1000, unreadableInput{t}, &stdout, &stderr, nil)
		if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "usage: nas-cockpit-api") {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stdout.String(), "--port") || strings.Contains(stdout.String(), "--bind") {
			t.Fatalf("unexpected TCP options in help: %s", &stdout)
		}
	}
}

func TestCLIRejectsInvalidJSON(t *testing.T) {
	for _, test := range []struct{ name, body, want string }{
		{"source-control", "", "operation is required"},
		{"source-control", "[]", "must be an object"},
		{"source-control", "null", "must be an object"},
		{"source-control", "\xff", "Invalid JSON"},
		{"source-control", "{} {}", "Invalid JSON"},
		{"source-control", strings.Repeat(" ", maxJSONInput+1), "input limit"},
		{"source-control", `{"operation":null}`, "must be a string"},
		{"source-control", `{"Operation":"status"}`, "operation is required"},
		{"source-control", `{"operation":"apply"}`, "Unsupported source-control operation"},
		{"update-control", `{"operation":"diff"}`, "Unsupported update operation"},
		{"metrics", `{"operation":"1y"}`, "Unsupported metrics operation"},
		{"first-start-reconcile", `{"note":"secret\u0000"}`, "note must be a string"},
		{"services-set", `{"service":"demo"}`, "mode is required"},
		{"services-set", strings.Repeat(" ", maxJSONInput+1), "input limit"},
		{"services-replace", `{"yaml":"secret"}`, "revision is required"},
		{"services-replace", `{"revision":"r"}`, "either yaml or document"},
		{"services-replace", `{"revision":"r","yaml":"secret","document":{}}`, "either yaml or document"},
		{"services-replace", `{"revision":"r","document":["secret"]}`, "document must be an object"},
		{"services-replace", `{"revision":"r","application":null,"yaml":"secret"}`, "application must be a string"},
		{"services-replace", strings.Repeat(" ", maxServicesInput+1), "input limit"},
		{"services-remove", `{"revision":"r"}`, "application is required"},
		{"services-split", `{}`, "revision is required"},
		{"disks-change", `{"request":["secret"]}`, "request must be an object"},
		{"disks-stop-test", `{}`, "disk is required"},
		{"agents-set", `{"revision":"r","settings":["secret"]}`, "settings must be an object"},
		{"agents-answer", `{"id":"a","answer":"secret"}`, "answer must be"},
		{"preset-review", `{}`, "source is required"},
		{"preset-install", `{"text":"secret"}`, "reviewed is required"},
	} {
		t.Run(test.want, func(t *testing.T) {
			var stderr bytes.Buffer
			code := cli([]string{test.name}, 0, strings.NewReader(test.body), io.Discard, &stderr, nil)
			if code != 1 || !strings.Contains(stderr.String(), test.want) || strings.Contains(stderr.String(), "secret") {
				t.Fatalf("exit %d, stderr %q", code, stderr.String())
			}
		})
	}
}

func TestCLIDispatchesTypedPayloads(t *testing.T) {
	t.Setenv("NAS_SETUP_SOCKET", "/run/custom.sock")
	for _, test := range []struct {
		args  []string
		input string
		want  payload
	}{
		{args: []string{"overview"}, want: emptyPayload{}},
		{args: []string{"operations"}, want: emptyPayload{}},
		{args: []string{"first-start-status"}, want: emptyPayload{}},
		{args: []string{"first-start-job-status", strings.Repeat("f", 24)}, want: jobPayload{strings.Repeat("f", 24)}},
		{args: []string{"action", "protected-restart"}, want: jobActionPayload{"protected-restart"}},
		{args: []string{"action", "custom-job"}, want: jobActionPayload{"custom-job"}},
		{args: []string{"action", "--", "demo"}, want: jobActionPayload{"demo"}},
		{args: []string{"serve"}, want: socketPayload{"/run/custom.sock"}},
		{args: []string{"serve", "--socket-path", "/run/explicit.sock"}, want: socketPayload{"/run/explicit.sock"}},
		{args: []string{"serve", "--socket-path=/run/explicit.sock"}, want: socketPayload{"/run/explicit.sock"}},
		{args: []string{"source-control"}, input: `{"operation":"diff","extra":true}`, want: operationPayload{"diff"}},
		{args: []string{"update-control"}, input: `{"operation":"apply"}`, want: operationPayload{"apply"}},
		{args: []string{"metrics"}, input: `{"operation":"7d"}`, want: operationPayload{"7d"}},
		{args: []string{"first-start-reconcile"}, input: `{"note":"\ud83d\ude00 \\ud800"}`, want: reconcilePayload{"😀 \\ud800"}},
		{args: []string{"first-start-reconcile"}, input: `{"note":"reviewed ✓"}`, want: reconcilePayload{"reviewed ✓"}},
		{args: []string{"services-document"}, want: emptyPayload{}},
		{args: []string{"services-set"}, input: `{"service":"demo","mode":"off"}`, want: modePayload{"demo", "off"}},
		{args: []string{"services-update"}, input: `{"service":"demo","mode":"major"}`, want: modePayload{"demo", "major"}},
		{args: []string{"services-replace"}, input: `{"revision":"r","yaml":"a: 1\n"}`, want: replacePayload{revision: "r", content: "a: 1\n"}},
		{args: []string{"services-replace"}, input: `{"revision":"r","application":"demo","document":{"n":1.50}}`, want: replacePayload{"r", "demo", `{"n":1.50}`, true}},
		{args: []string{"services-remove"}, input: `{"revision":"r","application":"demo"}`, want: removePayload{"r", "demo"}},
		{args: []string{"services-split"}, input: `{"revision":"r"}`, want: splitPayload{"r"}},
		{args: []string{"disks"}, want: emptyPayload{}},
		{args: []string{"database-copy"}, want: emptyPayload{}},
		{args: []string{"ca-certificate"}, want: emptyPayload{}},
		{args: []string{"update-keep"}, want: emptyPayload{}},
		{args: []string{"disks-change"}, input: `{"request":{"action":"grow"}}`, want: disksPayload{`{"action":"grow"}`}},
		{args: []string{"disks-stop-test"}, input: `{"disk":"/dev/disk/by-id/a"}`, want: diskPayload{"/dev/disk/by-id/a"}},
		{args: []string{"agents"}, want: emptyPayload{}},
		{args: []string{"agents-set"}, input: `{"revision":"r","settings":{"agents":{}}}`, want: agentsPayload{"r", `{"agents":{}}`}},
		{args: []string{"agents-answer"}, input: `{"id":"a","answer":"approve"}`, want: answerPayload{"a", true}},
		{args: []string{"agents-answer"}, input: `{"id":"a","answer":"deny"}`, want: answerPayload{"a", false}},
		{args: []string{"presets"}, want: emptyPayload{}},
		{args: []string{"preset-review"}, input: `{"source":"immich"}`, want: presetPayload{source: "immich"}},
		{args: []string{"preset-install"}, input: `{"text":"a: 1","reviewed":"d"}`, want: presetPayload{text: "a: 1", reviewed: "d"}},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			called := false
			code := cli(test.args, 0, strings.NewReader(test.input), io.Discard, &stderr, workerFunc(func(name string, p payload) error {
				called = true
				if name != test.args[0] || !reflect.DeepEqual(p, test.want) {
					t.Fatalf("unexpected action %q or payload %#v", name, p)
				}
				return nil
			}))
			if !called || code != 0 {
				t.Fatalf("worker called %t, exit %d, stderr %q", called, code, stderr.String())
			}
		})
	}
}

func TestCLIWorkerFailure(t *testing.T) {
	for want, failure := range map[int]error{
		1: errors.New("worker failed"),
		3: &cockpitapi.UncertainError{Message: "worker failed"},
	} {
		var stderr bytes.Buffer
		code := cli([]string{"overview"}, 0, unreadableInput{t}, io.Discard, &stderr, workerFunc(func(string, payload) error {
			return failure
		}))
		if code != want || stderr.String() != "nas-cockpit-api: worker failed\n" {
			t.Fatalf("exit %d, want %d, stderr %q", code, want, stderr.String())
		}
	}
}
