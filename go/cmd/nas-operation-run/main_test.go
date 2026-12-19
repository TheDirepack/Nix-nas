package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

func TestMain(m *testing.M) {
	if os.Getenv("NAS_OPERATION_RUN_TEST_MAIN") == "1" {
		main()
	}
	os.Exit(m.Run())
}

func setup(t *testing.T) string {
	t.Helper()
	// The installed runner receives this directory from systemd-tmpfiles.
	root := filepath.Join(t.TempDir(), "operations")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	previous := oplock.OperationRoot
	oplock.OperationRoot = root
	t.Setenv("NAS_OPERATION_ROOT", root)
	t.Setenv(oplock.CoordinationTokenEnv, "")
	_ = os.Unsetenv(oplock.CoordinationTokenEnv)
	t.Cleanup(func() { oplock.OperationRoot = previous })
	return root
}

func invokeRun(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestParseArgsGrammar(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want options
	}{
		{"command after dashes", []string{"--class", "state", "--action", "a", "--", "echo", "hi"},
			options{action: "a", hasAction: true, classes: []string{"state"}, command: []string{"--", "echo", "hi"}}},
		{"options after command belong to command", []string{"--class", "state", "--action", "a", "echo", "--class", "x"},
			options{action: "a", hasAction: true, classes: []string{"state"}, command: []string{"echo", "--class", "x"}}},
		{"double dashes kept", []string{"--class", "state", "--action", "a", "--", "--", "x"},
			options{action: "a", hasAction: true, classes: []string{"state"}, command: []string{"--", "--", "x"}}},
		{"trailing dashes", []string{"--class", "state", "--action", "a", "x", "--"},
			options{action: "a", hasAction: true, classes: []string{"state"}, command: []string{"x", "--"}}},
		{"equals and flags", []string{"--class=state", "--action=a", "--forward-termination", "x"},
			options{action: "a", hasAction: true, classes: []string{"state"}, forwardTermination: true, command: []string{"x"}}},
		{"flag after command is command", []string{"--class", "state", "x", "--validate-current"},
			options{classes: []string{"state"}, command: []string{"x", "--validate-current"}}},
		{"validate current", []string{"--class", "state", "--validate-current"},
			options{classes: []string{"state"}, validateCurrent: true}},
		{"abbreviation repeats class", []string{"--class", "state", "--cla", "network", "y"},
			options{classes: []string{"state", "network"}, command: []string{"y"}}},
		{"negative number value", []string{"--class", "state", "--action", "-1", "x"},
			options{action: "-1", hasAction: true, classes: []string{"state"}, command: []string{"x"}}},
		{"value with space", []string{"--class", "state", "--action", "-x y", "x"},
			options{action: "-x y", hasAction: true, classes: []string{"state"}, command: []string{"x"}}},
		{"lone dash is positional", []string{"--class", "state", "-"},
			options{classes: []string{"state"}, command: []string{"-"}}},
		{"last action wins", []string{"--class", "state", "--action", "a", "--action", "b", "x"},
			options{action: "b", hasAction: true, classes: []string{"state"}, command: []string{"x"}}},
		{"empty explicit action", []string{"--class", "state", "--action=", "x"},
			options{action: "", hasAction: true, classes: []string{"state"}, command: []string{"x"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseArgs(tc.args)
			if err != nil {
				t.Fatalf("error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestParseArgsRejections(t *testing.T) {
	choices := "'appliance', 'first-start', 'identity', 'network', 'runtime', 'secrets', 'state', 'storage', 'update'"
	cases := []struct {
		name    string
		args    []string
		message string
	}{
		{"no args", nil, "the following arguments are required: --class"},
		{"dashes first", []string{"--", "--class", "state", "x"}, "the following arguments are required: --class"},
		{"bad class", []string{"--class", "foo", "x"}, "argument --class: invalid choice: 'foo' (choose from " + choices + ")"},
		{"class missing value", []string{"--class"}, "argument --class: expected one argument"},
		{"class value is dashes", []string{"--class", "state", "--class", "--", "x"}, "argument --class: expected one argument"},
		{"action missing value", []string{"--class", "state", "--action"}, "argument --action: expected one argument"},
		{"action value is dashes", []string{"--class", "state", "--action", "--", "x"}, "argument --action: expected one argument"},
		{"action value is option", []string{"--class", "state", "--action", "--action", "x"}, "argument --action: expected one argument"},
		{"flag with value", []string{"--class", "state", "--validate-current=1"}, "argument --validate-current: ignored explicit argument '1'"},
		{"unknown long", []string{"--class", "state", "--action", "a", "--bogus", "x"}, "unrecognized arguments: --bogus"},
		{"unknown short", []string{"--class", "state", "-x"}, "unrecognized arguments: -x"},
		{"short help value", []string{"-hx"}, "argument -h/--help: ignored explicit argument 'x'"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseArgs(tc.args)
			if err == nil || err.help || err.message != tc.message {
				t.Fatalf("err = %+v, want %q", err, tc.message)
			}
		})
	}
	for _, args := range [][]string{{"-h"}, {"--help"}, {"--class", "state", "--he"}} {
		if _, err := parseArgs(args); err == nil || !err.help {
			t.Fatalf("%v: expected help", args)
		}
	}
	if _, err := parseArgs([]string{"--class", "state", "x", "-h"}); err != nil {
		t.Fatalf("-h after the command must belong to it: %v", err)
	}
}

func TestUsageErrorsExitTwoWithUsageOnStderr(t *testing.T) {
	setup(t)
	for _, args := range [][]string{
		{"--class", "storage", "--", "/bin/true"},
		{"--action", "x", "--class", "storage"},
		{"--action", "x", "--class", "storage", "--"},
		{"--class", "state", "--validate-current", "x"},
		{"--class", "state", "--validate-current", "--"},
		{"--action", "", "--class", "storage", "--", "/bin/true"},
	} {
		code, stdout, stderr := invokeRun(args...)
		if code != 2 || stdout != "" || !strings.HasPrefix(stderr, usageText+prog+": error: ") {
			t.Fatalf("%v: code %d stdout %q stderr %q", args, code, stdout, stderr)
		}
	}
	_, _, stderr := invokeRun("--class", "storage", "--", "/bin/true")
	if !strings.HasSuffix(stderr, "nas-operation-run: error: --action is required when launching a command\n") {
		t.Fatal(stderr)
	}
	_, _, stderr = invokeRun("--action", "x", "--class", "storage")
	if !strings.HasSuffix(stderr, "nas-operation-run: error: a command is required after --\n") {
		t.Fatal(stderr)
	}
	_, _, stderr = invokeRun("--class", "state", "--validate-current", "x")
	if !strings.HasSuffix(stderr, "nas-operation-run: error: --validate-current does not accept a command\n") {
		t.Fatal(stderr)
	}
}

func TestHelpGoesToStdoutExitZero(t *testing.T) {
	code, stdout, stderr := invokeRun("-h")
	if code != 0 || stdout != helpText || stderr != "" {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
}

func TestValidateCurrentWithoutParentTokenReturns76(t *testing.T) {
	setup(t)
	code, _, stderr := invokeRun("--class", "storage", "--validate-current")
	if code != 76 || stderr != "nas-operation-run: no parent operation coordination token is present\n" {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
}

func TestNestedValidationAndCommandExecution(t *testing.T) {
	setup(t)
	outer, err := oplock.Acquire("outer", []string{"state"}, oplock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer outer.Release()
	if code, _, stderr := invokeRun("--class", "state", "--validate-current"); code != 0 {
		t.Fatalf("code %d %s", code, stderr)
	}
	if code, _, _ := invokeRun("--action", "nested", "--class", "state", "--", "bash", "-c", "exit 7"); code != 7 {
		t.Fatalf("code %d", code)
	}
	code, _, stderr := invokeRun("--action", "nested", "--class", "storage", "--", "/bin/true")
	if code != 76 || !strings.Contains(stderr, "nas-operation-run: The parent operation does not cover the requested mutation class") {
		t.Fatalf("code %d %q", code, stderr)
	}
}

func TestStaleParentTokenRejectedForValidationAndExecution(t *testing.T) {
	setup(t)
	parent, err := oplock.Acquire("parent", []string{"state"}, oplock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	token := parent.Active.CoordinationToken
	parent.Release()
	t.Setenv(oplock.CoordinationTokenEnv, token)
	marker := filepath.Join(t.TempDir(), "ran")
	for _, args := range [][]string{
		{"--class", "state", "--validate-current"},
		{"--action", "nested", "--class", "state", "--", "/bin/touch", marker},
	} {
		code, _, stderr := invokeRun(args...)
		if code != 76 || stderr != "nas-operation-run: The parent operation no longer owns the appliance mutation lock\n" {
			t.Fatalf("code %d %q", code, stderr)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("command executed with a stale token")
	}
}

func TestContenderFailsWithoutExecutingCommand(t *testing.T) {
	setup(t)
	holder, err := oplock.Acquire("backup", []string{"storage"}, oplock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	_ = os.Unsetenv(oplock.CoordinationTokenEnv)
	marker := filepath.Join(t.TempDir(), "ran")
	code, _, stderr := invokeRun("--action", "update", "--class", "update", "--", "/bin/touch", marker)
	if code != 75 || stderr != "nas-operation-run: Another privileged operation conflicts with update\n" {
		t.Fatalf("code %d %q", code, stderr)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("contender executed its command")
	}
}

func TestChildReceivesCoordinationTokenAndLockIsReleased(t *testing.T) {
	root := setup(t)
	out := filepath.Join(t.TempDir(), "token")
	code, _, stderr := invokeRun("--action", "run", "--class", "runtime", "--", "bash", "-c",
		`printf %s "$`+oplock.CoordinationTokenEnv+`" > "$1"`, "sh", out)
	if code != 0 {
		t.Fatalf("code %d %s", code, stderr)
	}
	token, _ := os.ReadFile(out)
	if len(token) != 32 {
		t.Fatalf("token %q", token)
	}
	raw, _ := os.ReadFile(filepath.Join(root, oplock.LockPathName))
	if len(raw) != 0 {
		t.Fatalf("lock metadata left behind: %q", raw)
	}
	if _, set := os.LookupEnv(oplock.CoordinationTokenEnv); set {
		t.Fatal("token leaked into the parent environment")
	}
}

func TestMissingCommandFailsWithExitOneAndReleasesLock(t *testing.T) {
	setup(t)
	code, _, stderr := invokeRun("--action", "run", "--class", "runtime", "--", "/nonexistent/nas-command")
	if code != 1 || !strings.HasPrefix(stderr, "nas-operation-run: ") {
		t.Fatalf("code %d %q", code, stderr)
	}
	code, _, _ = invokeRun("--action", "run", "--class", "runtime", "--", "nas-command-not-on-path")
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	state, err := oplock.OperationState()
	if err != nil || len(state.BusyClasses) != 0 {
		t.Fatalf("state %+v err %v", state, err)
	}
}

func TestChildKilledBySignalReportsPythonStatus(t *testing.T) {
	setup(t)
	code, _, _ := invokeRun("--action", "run", "--class", "runtime", "--", "bash", "-c", "kill -TERM $$")
	if code != 241 {
		t.Fatalf("code %d, want 241 (Python SystemExit(-15))", code)
	}
}

func startCLI(t *testing.T, root string, args ...string) (*exec.Cmd, io.WriteCloser, *bufio.Reader) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "NAS_OPERATION_RUN_TEST_MAIN=1", "NAS_OPERATION_ROOT="+root)
	cmd.Env = removeEnv(cmd.Env, oplock.CoordinationTokenEnv)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, stdin, bufio.NewReader(stdout)
}

func removeEnv(environment []string, key string) []string {
	out := environment[:0:0]
	for _, entry := range environment {
		if !strings.HasPrefix(entry, key+"=") {
			out = append(out, entry)
		}
	}
	return out
}

func readLine(t *testing.T, reader *bufio.Reader) string {
	t.Helper()
	done := make(chan string, 1)
	go func() {
		line, _ := reader.ReadString('\n')
		done <- strings.TrimSpace(line)
	}()
	select {
	case line := <-done:
		return line
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for child output")
		return ""
	}
}

func TestForwardedSignalsKeepLockHeldUntilChildExits(t *testing.T) {
	for _, tc := range []struct {
		name string
		sig  syscall.Signal
	}{{"SIGTERM", syscall.SIGTERM}, {"SIGINT", syscall.SIGINT}, {"SIGHUP", syscall.SIGHUP}} {
		t.Run(tc.name, func(t *testing.T) {
			root := setup(t)
			script := `trap 'echo interrupted; read x; exit 130' ` + strings.TrimPrefix(tc.name, "SIG") + `; echo ready; while :; do sleep 0.05; done`
			cmd, stdin, stdout := startCLI(t, root, "--action", "create", "--class", "storage", "--forward-termination",
				"--", "bash", "-c", script)
			if got := readLine(t, stdout); got != "ready" {
				t.Fatalf("got %q", got)
			}
			if err := cmd.Process.Signal(tc.sig); err != nil {
				t.Fatal(err)
			}
			if got := readLine(t, stdout); got != "interrupted" {
				t.Fatalf("got %q", got)
			}
			if _, err := oplock.Acquire("lock", []string{"storage"}, oplock.Options{}); err == nil {
				t.Fatal("contender acquired the lock during child cleanup")
			}
			_, _ = io.WriteString(stdin, "x\n")
			err := cmd.Wait()
			exitErr, ok := err.(*exec.ExitError)
			if !ok || exitErr.ExitCode() != 130 {
				t.Fatalf("wait err = %v", err)
			}
			state, err := oplock.OperationState()
			if err != nil || len(state.BusyClasses) != 0 {
				t.Fatalf("state %+v err %v", state, err)
			}
		})
	}
}

func TestWithoutForwardTerminationSIGTERMKillsCoordinatorAndReleasesLock(t *testing.T) {
	root := setup(t)
	cmd, _, stdout := startCLI(t, root, "--action", "create", "--class", "storage", "--",
		"bash", "-c", "echo ready; sleep 30")
	if got := readLine(t, stdout); got != "ready" {
		t.Fatalf("got %q", got)
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	_ = cmd.Wait()
	if cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
		t.Fatalf("status %v", cmd.ProcessState)
	}
	acquired, err := oplock.Acquire("after", []string{"storage"}, oplock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	acquired.Release()
}

func TestInheritedDuplicateTokenEntriesForwardOnlyTheValidatedToken(t *testing.T) {
	root := setup(t)
	parent, err := oplock.Acquire("parent", []string{"state"}, oplock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Release()
	token := parent.Active.CoordinationToken
	out := filepath.Join(t.TempDir(), "env")
	// Only a raw fork can present a repeated key; the Go runtime keeps the first.
	environment := append(removeEnv(os.Environ(), oplock.CoordinationTokenEnv),
		"NAS_OPERATION_RUN_TEST_MAIN=1", "NAS_OPERATION_ROOT="+root,
		oplock.CoordinationTokenEnv+"="+token, oplock.CoordinationTokenEnv+"=not-the-token")
	// The child dumps its raw environment so the test can count the actual
	// entries: reading "$TOKEN" alone would also pass if duplicates survived and
	// the shell happened to expand the valid one.
	argv := []string{os.Args[0], "--action", "nested", "--class", "state", "--", "bash", "-c",
		`env > "$1"`, "sh", out}
	pid, err := syscall.ForkExec(os.Args[0], argv, &syscall.ProcAttr{
		Env: environment, Files: []uintptr{os.Stdin.Fd(), os.Stdout.Fd(), os.Stderr.Fd()},
	})
	if err != nil {
		t.Fatal(err)
	}
	var status syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &status, 0, nil); err != nil || status.ExitStatus() != 0 {
		t.Fatalf("wait: %v, status %v", err, status)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	prefix := oplock.CoordinationTokenEnv + "="
	entries := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		entries++
		if strings.TrimPrefix(line, prefix) != token {
			t.Fatalf("child saw entry %q, validated %q", line, token)
		}
	}
	if entries != 1 {
		t.Fatalf("child saw %d %s entries, want exactly one", entries, oplock.CoordinationTokenEnv)
	}
}

func TestLookPathUsesOnlyTheGivenEnvironment(t *testing.T) {
	dir := t.TempDir()
	for name, mode := range map[string]os.FileMode{"tool": 0o755, "plain": 0o644} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "/nonexistent")
	environment := []string{"PATH=/nonexistent2:" + dir}
	if got, err := lookPath("tool", environment); err != nil || got != filepath.Join(dir, "tool") {
		t.Fatalf("lookPath(tool) = %q, %v", got, err)
	}
	for _, name := range []string{"plain", "subdir", "missing"} {
		if got, err := lookPath(name, environment); err == nil || !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("lookPath(%s) = %q, %v", name, got, err)
		}
	}
	if got, err := lookPath("./relative", environment); err != nil || got != "./relative" {
		t.Fatalf("lookPath(./relative) = %q, %v", got, err)
	}
}
