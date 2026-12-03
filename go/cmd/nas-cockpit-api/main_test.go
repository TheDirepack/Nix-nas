package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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

func TestCLIDispatchesTypedWorkerArguments(t *testing.T) {
	t.Setenv("NAS_SETUP_SOCKET", "/run/custom.sock")
	for _, test := range []struct {
		args, workerArgs []string
		input, body      string
	}{
		{args: []string{"overview"}},
		{args: []string{"operations"}},
		{args: []string{"first-start-status"}},
		{args: []string{"first-start-job-status", strings.Repeat("f", 24)}, workerArgs: []string{strings.Repeat("f", 24)}},
		{args: []string{"action", "protected-restart"}, workerArgs: []string{"protected-restart"}},
		{args: []string{"action", "custom-job"}, workerArgs: []string{"custom-job"}},
		{args: []string{"managed-service", "--", "demo", "on-demand"}, workerArgs: []string{"demo", "on-demand"}},
		{args: []string{"serve"}, workerArgs: []string{"/run/custom.sock"}},
		{args: []string{"serve", "--socket-path", "/run/explicit.sock"}, workerArgs: []string{"/run/explicit.sock"}},
		{args: []string{"serve", "--socket-path=/run/explicit.sock"}, workerArgs: []string{"/run/explicit.sock"}},
		{args: []string{"source-control"}, input: `{"operation":"diff","extra":true}`, body: `{"operation":"diff"}`},
		{args: []string{"update-control"}, input: `{"operation":"apply"}`, body: `{"operation":"apply"}`},
		{args: []string{"first-start-reconcile"}, input: `{"note":"\ud83d\ude00 \\ud800"}`, body: `{"note":"😀 \\ud800"}`},
		{args: []string{"first-start-reconcile"}, input: `{"note":"reviewed ✓"}`, body: `{"note":"reviewed ✓"}`},
		{
			args: []string{"first-start"}, input: firstStartJSON(`,"administrator":{"password":"another-test-secret"}`),
			body: firstStartJSON(`,"administrator":{"password":"another-test-secret"},"devices":[],"allowDestructiveStorage":false,"confirmPasswordReapply":false,"encryptStorage":true`),
		},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			called := false
			code := cli(test.args, 0, strings.NewReader(test.input), io.Discard, &stderr, func(name string, p payload) error {
				called = true
				args, body := p.workerInput()
				if name != test.args[0] || !reflect.DeepEqual(args, test.workerArgs) {
					t.Fatalf("unexpected worker action %q or args %q", name, args)
				}
				if test.body == "" {
					if body != nil {
						t.Fatal("unexpected worker stdin")
					}
					return nil
				}
				var got, want map[string]any
				if json.Unmarshal(body, &got) != nil || json.Unmarshal([]byte(test.body), &want) != nil || !reflect.DeepEqual(got, want) {
					t.Fatal("worker did not receive the expected JSON")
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
	if workerPath == "" {
		if err := runWorker("overview", emptyPayload{}); err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Fatalf("expected an unconfigured worker error, got %v", err)
		}
	}
}

// The exec path replaces the process, so exercise it in a child test process.
func TestWorkerExec(t *testing.T) {
	const scriptKey = "NAS_COCKPIT_TEST_WORKER"
	if script := os.Getenv(scriptKey); script != "" {
		shell, err := exec.LookPath("bash")
		if err != nil {
			t.Fatal(err)
		}
		workerPath = shell
		t.Fatal(runWorker(script, operationPayload{"status"}))
	}
	script := filepath.Join(t.TempDir(), "worker")
	if err := os.WriteFile(script, []byte(`printf '%s\n' "$#"; cat; exit 17`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWorkerExec$") // #nosec G204 -- re-execute the test binary
	cmd.Env = append(os.Environ(), scriptKey+"="+script)
	cmd.Stdin = strings.NewReader("the original stdin is replaced")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 17 || string(out) != "0\n"+`{"operation":"status"}`+"\n" {
		t.Fatalf("worker failed to consume canonical stdin or preserve its exit status: %v, %q", err, out)
	}
}
