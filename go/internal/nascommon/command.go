package nascommon

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
)

// CommandResult is the outcome of RunCommand. A child killed by a signal
// reports the negative signal number; a timeout reports 124.
type CommandResult struct {
	ReturnCode int
	Stdout     string
	Stderr     string
}

// RunOptions tunes RunCommand. The zero value means a 120 second timeout, a
// 1 MiB per-stream capture limit, captured output and inherited stdin.
type RunOptions struct {
	// Timeout of 0 selects 120 seconds.
	Timeout time.Duration
	// HasInput selects piping Input to the child's stdin. Failure output of
	// such a child is replaced with a fixed diagnostic so protected input can
	// never be reflected into errors or journals.
	HasInput bool
	Input    string
	// ShowErrors keeps the failure output of a child with Input. Use it only
	// when the input is no secret.
	ShowErrors bool
	// Env entries override the inherited environment.
	Env map[string]string
	// MaxOutputBytes bounds each captured stream; 0 selects 1 MiB and a
	// negative value keeps nothing.
	MaxOutputBytes int
	// NoCapture lets the child inherit stdout and stderr.
	NoCapture bool
}

type limitedBuffer struct {
	mu        sync.Mutex
	data      []byte
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remaining := max(0, b.limit-len(b.data))
	b.data = append(b.data, p[:min(len(p), remaining)]...)
	if len(p) > remaining {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) text() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	text := naslog.DecodeUTF8Replace(b.data)
	if b.truncated {
		text += "\n[output truncated]"
	}
	return text
}

// RunCommand runs argv (no shell) with bounded streaming output. The child
// runs in its own session and a timeout terminates the whole process group,
// so wrapper descendants cannot outlive a privileged orchestration timeout.
// The error is non-nil only when the command could not be started.
func RunCommand(argv []string, opts RunOptions) (CommandResult, error) {
	if len(argv) == 0 {
		return CommandResult{}, errors.New("empty command")
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	limit := opts.MaxOutputBytes
	switch {
	case limit == 0:
		limit = 1024 * 1024
	case limit < 0:
		limit = 0
	}
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- callers select the executable and pass discrete arguments without shell expansion
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = 2 * time.Second
	if opts.Env != nil {
		cmd.Env = os.Environ()
		for key, value := range opts.Env {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	stdout, stderr := &limitedBuffer{limit: limit}, &limitedBuffer{limit: limit}
	if opts.NoCapture {
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	} else {
		cmd.Stdout, cmd.Stderr = stdout, stderr
	}
	if opts.HasInput {
		cmd.Stdin = stringReader(opts.Input)
	} else {
		cmd.Stdin = os.Stdin
	}
	if err := cmd.Start(); err != nil {
		return CommandResult{}, err
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()

	timedOut := false
	select {
	case <-done:
	case <-time.After(timeout):
		timedOut = true
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		}
	}

	switch {
	case timedOut && opts.HasInput && !opts.ShowErrors:
		return CommandResult{124, "", "Command timed out after receiving protected standard input"}, nil
	case timedOut:
		return CommandResult{124, stdout.text(), "Command timed out"}, nil
	}
	code := cmd.ProcessState.ExitCode()
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		code = -int(status.Signal())
	}
	if code != 0 && opts.HasInput && !opts.ShowErrors {
		return CommandResult{code, "", "Command failed after receiving protected standard input"}, nil
	}
	return CommandResult{code, stdout.text(), stderr.text()}, nil
}
