package osupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// command prepares a child that a signal to this process ends as well.
func (u *updater) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed tools, the recorded systems and the probe of the administrator, without a shell
	cmd.Env = u.environment
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = u.stdout, u.stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 30 * time.Second
	return cmd
}

// finish turns the end of a child into an error with its exit status.
func (u *updater) finish(cmd *exec.Cmd, err error) error {
	if err == nil {
		return nil
	}
	if u.ctx.Err() != nil {
		return context.Cause(u.ctx)
	}
	name := filepath.Base(cmd.Path)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() > 0 {
		return &exitError{exit.ExitCode(), fmt.Sprintf("%s failed with exit status %d", name, exit.ExitCode())}
	}
	return fmt.Errorf("%s failed: %w", name, err)
}

// run shows the output of a command.
func (u *updater) run(name string, args ...string) error {
	cmd := u.command(u.ctx, name, args...)
	return u.finish(cmd, cmd.Run())
}

// quiet runs a command and drops its output.
func (u *updater) quiet(name string, args ...string) error {
	cmd := u.command(u.ctx, name, args...)
	cmd.Stdout = nil
	return u.finish(cmd, cmd.Run())
}

// output returns what a command wrote to standard output, also when it failed.
func (u *updater) output(name string, args ...string) (string, error) {
	cmd := u.command(u.ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	err := u.finish(cmd, cmd.Run())
	return strings.TrimRight(out.String(), "\n"), err
}

// ask is output for a question whose failure is an answer.
func (u *updater) ask(name string, args ...string) (string, error) {
	cmd := u.command(u.ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, nil
	err := u.finish(cmd, cmd.Run())
	return strings.TrimRight(out.String(), "\n"), err
}

// pause waits between two looks at the system. It ends early on a signal.
func (u *updater) pause() error {
	select {
	case <-u.ctx.Done():
		return context.Cause(u.ctx)
	case <-time.After(u.poll):
		return nil
	}
}

func requireCommands(names ...string) error {
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			return errors.New("Missing command: " + name)
		}
	}
	return nil
}
