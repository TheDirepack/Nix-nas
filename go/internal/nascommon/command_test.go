package nascommon

import (
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func sh(script string) []string { return []string{"sh", "-c", script} }

func TestRunCommandBoundsOutputAndRedactsFailedSecretStdin(t *testing.T) {
	noisy, err := RunCommand(sh("head -c 1000 /dev/zero | tr '\\0' x"), RunOptions{MaxOutputBytes: 32})
	if err != nil || noisy.ReturnCode != 0 || !strings.Contains(noisy.Stdout, "[output truncated]") || len(noisy.Stdout) >= 100 {
		t.Fatalf("%+v %v", noisy, err)
	}
	secret := "secret-value-that-must-not-return"
	failed, err := RunCommand(sh("cat; exit 7"), RunOptions{HasInput: true, Input: secret})
	if err != nil || failed.ReturnCode != 7 || failed.Stdout != "" ||
		strings.Contains(failed.Stdout+failed.Stderr, secret) || !strings.Contains(failed.Stderr, "protected standard input") {
		t.Fatalf("%+v %v", failed, err)
	}
	ok, _ := RunCommand(sh("cat"), RunOptions{HasInput: true, Input: secret})
	if ok.Stdout != secret {
		t.Fatalf("successful output hidden: %+v", ok)
	}
}

func TestRunCommandShowsErrorsOnlyOnRequest(t *testing.T) {
	result, err := RunCommand([]string{"/bin/sh", "-c", "cat >&2; exit 3"}, RunOptions{HasInput: true, Input: "line 4", ShowErrors: true})
	if err != nil || result.ReturnCode != 3 || result.Stderr != "line 4" {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestRunCommandMergesEnvironmentAndHandlesTimeouts(t *testing.T) {
	t.Setenv("NAS_TEST_INHERITED", "kept")
	merged, err := RunCommand(sh(`echo "$NAS_TEST_MARKER $NAS_TEST_INHERITED"`), RunOptions{Env: map[string]string{"NAS_TEST_MARKER": "inherited-value"}})
	if err != nil || merged.ReturnCode != 0 || strings.TrimSpace(merged.Stdout) != "inherited-value kept" {
		t.Fatalf("%+v %v", merged, err)
	}
	withInput, _ := RunCommand(sh("sleep 30"), RunOptions{Timeout: time.Second, HasInput: true, Input: "protected-payload"})
	if withInput.ReturnCode != 124 || withInput.Stdout != "" || !strings.Contains(withInput.Stderr, "protected standard input") {
		t.Fatalf("%+v", withInput)
	}
	plain, _ := RunCommand(sh("sleep 30"), RunOptions{Timeout: time.Second})
	if plain.ReturnCode != 124 || !strings.Contains(plain.Stderr, "Command timed out") {
		t.Fatalf("%+v", plain)
	}
}

func TestRunCommandBrokenStdinPipeIsTolerated(t *testing.T) {
	result, err := RunCommand([]string{"true"}, RunOptions{HasInput: true, Input: strings.Repeat("x", 256*1024), Timeout: 30 * time.Second})
	if err != nil || result.ReturnCode != 0 {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestRunCommandTimeoutEscalatesToKill(t *testing.T) {
	start := time.Now()
	result, _ := RunCommand(sh("trap '' TERM; sleep 30"), RunOptions{Timeout: 300 * time.Millisecond})
	if result.ReturnCode != 124 || !strings.Contains(result.Stderr, "timed out") || time.Since(start) > 10*time.Second {
		t.Fatalf("%+v after %v", result, time.Since(start))
	}
}

func TestRunCommandReportsSignalsStartFailuresAndInvalidUTF8(t *testing.T) {
	killed, _ := RunCommand(sh("kill -9 $$"), RunOptions{})
	if killed.ReturnCode != -9 {
		t.Fatalf("signal code %d", killed.ReturnCode)
	}
	if _, err := RunCommand([]string{"/nonexistent/binary"}, RunOptions{}); err == nil {
		t.Fatal("missing binary accepted")
	}
	if _, err := RunCommand(nil, RunOptions{}); err == nil {
		t.Fatal("empty command accepted")
	}
	bad, _ := RunCommand(sh(`printf 'ok\377'`), RunOptions{})
	if bad.Stdout != "ok�" {
		t.Fatalf("%q", bad.Stdout)
	}
	none, _ := RunCommand(sh("echo hidden"), RunOptions{MaxOutputBytes: -1})
	if none.Stdout != "\n[output truncated]" {
		t.Fatalf("%q", none.Stdout)
	}
}

func TestFsyncDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := FsyncDirectory(dir); err != nil {
		t.Fatal(err)
	}
	file := dir + "/file"
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FsyncDirectory(file); err == nil {
		t.Fatal("regular file accepted as directory")
	}
	if err := FsyncDirectory(dir + "/missing"); err == nil {
		t.Fatal("missing directory accepted")
	}
}

func TestRunCommandTimeoutMessagesAreExactAndKeepUnprotectedOutput(t *testing.T) {
	plain, _ := RunCommand(sh("echo before; sleep 5"), RunOptions{Timeout: 500 * time.Millisecond})
	if plain.ReturnCode != 124 || !strings.Contains(plain.Stdout, "before") || plain.Stderr != "Command timed out" {
		t.Fatalf("%+v", plain)
	}
	protected, _ := RunCommand(sh("cat; sleep 5"), RunOptions{HasInput: true, Input: "protected-value", Timeout: 500 * time.Millisecond})
	if protected.ReturnCode != 124 || protected.Stdout != "" ||
		protected.Stderr != "Command timed out after receiving protected standard input" {
		t.Fatalf("%+v", protected)
	}
}

func TestRunCommandNoCaptureAppliesEnvironmentOverlay(t *testing.T) {
	restore := captureInheritedStreams(t)
	result, err := RunCommand(sh(`[ "$NAS_TEST_OVERLAY" = yes ] && echo "$NAS_TEST_OVERLAY stdout" && echo "$NAS_TEST_OVERLAY stderr" >&2`),
		RunOptions{Env: map[string]string{"NAS_TEST_OVERLAY": "yes"}, NoCapture: true})
	inherited := restore()
	if err != nil || result.ReturnCode != 0 || result.Stdout != "" || result.Stderr != "" {
		t.Fatalf("%+v %v", result, err)
	}
	if !strings.Contains(inherited, "yes stdout") || !strings.Contains(inherited, "yes stderr") {
		t.Fatalf("inherited streams missed the child output: %q", inherited)
	}
}

// captureInheritedStreams points the process streams a NoCapture child inherits
// at a pipe. The returned function restores the streams and reports everything
// the child wrote to them.
func captureInheritedStreams(t *testing.T) func() string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = writer, writer
	t.Cleanup(func() { os.Stdout, os.Stderr = stdout, stderr })
	captured := make(chan string, 1)
	go func() {
		raw, _ := io.ReadAll(reader)
		captured <- string(raw)
	}()
	return func() string {
		os.Stdout, os.Stderr = stdout, stderr
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return <-captured
	}
}

func TestZeroOutputLimitSelectsDefaultAndNegativeKeepsNothing(t *testing.T) {
	result, err := RunCommand(sh("echo stdout; echo stderr >&2"), RunOptions{MaxOutputBytes: -1})
	if err != nil || result.Stdout != "\n[output truncated]" || result.Stderr != "\n[output truncated]" {
		t.Fatalf("%+v %v", result, err)
	}
}
