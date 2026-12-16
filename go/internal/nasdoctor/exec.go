package nasdoctor

import (
	"bytes"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

type boundedWriter struct {
	data  bytes.Buffer
	limit int
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if room := w.limit - w.data.Len(); room > 0 {
		w.data.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// runWithInput runs argv with input on stdin and returns its bounded output.
// Unlike nascommon.RunCommand it keeps stderr on failure: the input is a
// service document, not a secret, and the compiler's message is the
// diagnostic. A timeout is reported as exit code 124.
func runWithInput(argv []string, input string, timeout time.Duration) (nascommon.CommandResult, error) {
	// #nosec G204 -- diagnostics pass fixed executables and argument vectors.
	command := exec.Command(argv[0], argv[1:]...)
	stdout, stderr := &boundedWriter{limit: 16 << 20}, &boundedWriter{limit: 1 << 20}
	command.Stdin, command.Stdout, command.Stderr = strings.NewReader(input), stdout, stderr
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	command.WaitDelay = 2 * time.Second
	if err := command.Start(); err != nil {
		return nascommon.CommandResult{}, err
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case <-done:
	case <-time.After(timeout):
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-done
		return nascommon.CommandResult{ReturnCode: 124, Stderr: "Command timed out"}, nil
	}
	code := command.ProcessState.ExitCode()
	return nascommon.CommandResult{ReturnCode: code, Stdout: stdout.data.String(), Stderr: stderr.data.String()}, nil
}
