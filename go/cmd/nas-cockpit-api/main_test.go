package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

type unreadableInput struct{ t *testing.T }

func (in unreadableInput) Read([]byte) (int, error) {
	in.t.Fatal("dispatcher read stdin before admission")
	return 0, io.EOF
}

func TestCLIRejectsBeforeDispatch(t *testing.T) {
	for _, test := range []struct {
		args []string
		uid  int
		code int
		want string
	}{
		{[]string{"first-start"}, 1000, 1, "requires Cockpit superuser escalation"},
		{[]string{"action", "--", "--help"}, 1000, 1, "requires Cockpit superuser escalation"},
		{nil, 0, 2, "usage:"},
		{[]string{"feature", "ai", "always"}, 0, 2, "usage:"},
		{[]string{"--fuzz-;$(touch marker)"}, 0, 2, "usage:"},
		{[]string{"overview", "extra"}, 0, 2, "incorrect number"},
		{[]string{"source-control", "--extra"}, 0, 2, "unexpected option"},
		{[]string{"serve", "--port", "8080"}, 0, 2, "expected --socket-path"},
		{[]string{"first-start-job-status", "../job"}, 0, 1, "Invalid first-start job identifier"},
		{[]string{"action", "systemctl; reboot"}, 0, 1, "invalid V2 job identifier"},
		{[]string{"managed-service", "copyparty;touch marker", "always"}, 0, 1, "Invalid Managed Services"},
		{[]string{"managed-service", "demo", "enable"}, 0, 2, "Invalid service mode"},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			code := cli(test.args, test.uid, unreadableInput{t}, io.Discard, &stderr, func(string, payload) error {
				t.Fatal("rejected request reached the worker")
				return nil
			})
			if code != test.code || !strings.Contains(stderr.String(), test.want) {
				t.Fatalf("exit %d, stderr %q", code, stderr.String())
			}
		})
	}
}

func TestCLIHelpWithoutRoot(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"serve", "-h"}, {"managed-service", "--help"}} {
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
		{"first-start", `{"password":"\ud800secret"}`, "Invalid JSON"},
		{"first-start-reconcile", `{"note":"secret\u0000"}`, "note must be a string"},
		{"first-start", `{"password":"secret\n"}`, "password must be a single line"},
		{"first-start", `{"password":"secret","planDigest":"ABC"}`, "Invalid first-start plan digest"},
		{"first-start", firstStartJSON(`,"devices":["/dev/test","/dev/test"]`), "devices contain duplicates"},
		{"first-start", firstStartJSON(`,"devices":[null]`), "devices must be a bounded list"},
		{"first-start", firstStartJSON(`,"encryptStorage":null`), "flags must be boolean"},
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

func firstStartJSON(extra string) string {
	return `{"password":"test-only-secret","planDigest":"` + strings.Repeat("a", 64) + `"` + extra + "}"
}

func TestCLIDispatchesTypedPayloads(t *testing.T) {
	t.Setenv("NAS_SETUP_SOCKET", "/run/custom.sock")
	digest := strings.Repeat("a", 64)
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
		{args: []string{"managed-service", "--", "demo", "on-demand"}, want: servicePayload{"demo", "on-demand"}},
		{args: []string{"serve"}, want: socketPayload{"/run/custom.sock"}},
		{args: []string{"serve", "--socket-path", "/run/explicit.sock"}, want: socketPayload{"/run/explicit.sock"}},
		{args: []string{"serve", "--socket-path=/run/explicit.sock"}, want: socketPayload{"/run/explicit.sock"}},
		{args: []string{"source-control"}, input: `{"operation":"diff","extra":true}`, want: operationPayload{"diff"}},
		{args: []string{"update-control"}, input: `{"operation":"apply"}`, want: operationPayload{"apply"}},
		{args: []string{"first-start-reconcile"}, input: `{"note":"\ud83d\ude00 \\ud800"}`, want: reconcilePayload{"😀 \\ud800"}},
		{args: []string{"first-start-reconcile"}, input: `{"note":"reviewed ✓"}`, want: reconcilePayload{"reviewed ✓"}},
		{
			args: []string{"first-start"}, input: firstStartJSON(`,"administrator":{"password":"another-test-secret"}`),
			want: firstStartPayload{
				Password: "test-only-secret", Administrator: json.RawMessage(`{"password":"another-test-secret"}`),
				PlanDigest: digest, Devices: []string{}, EncryptStorage: true,
			},
		},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			called := false
			code := cli(test.args, 0, strings.NewReader(test.input), io.Discard, &stderr, func(name string, p payload) error {
				called = true
				if name != test.args[0] || !reflect.DeepEqual(p, test.want) {
					t.Fatalf("unexpected action %q or payload %#v", name, p)
				}
				return nil
			})
			if !called || code != 0 {
				t.Fatalf("worker called %t, exit %d, stderr %q", called, code, stderr.String())
			}
		})
	}
}

func TestCLIWorkerFailure(t *testing.T) {
	var stderr bytes.Buffer
	code := cli([]string{"overview"}, 0, unreadableInput{t}, io.Discard, &stderr, func(string, payload) error {
		return errors.New("worker failed")
	})
	if code != 1 || stderr.String() != "nas-cockpit-api: worker failed\n" {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
}
