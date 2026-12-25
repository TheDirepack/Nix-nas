package nativetool

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

type Systemctl string

func (systemctl Systemctl) Run(ctx context.Context, timeout time.Duration, args ...string) (stdout, detail string, status int, err error) {
	deadline, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(deadline, string(systemctl), []string(args)...) // #nosec G204 G702 -- pinned systemctl with validated verbs and unit names
	cmd.WaitDelay = time.Second
	var output, diagnostic Output
	cmd.Stdout, cmd.Stderr = &output, &diagnostic
	err = cmd.Run()
	stdout, detail = strings.TrimSpace(output.String()), strings.TrimSpace(diagnostic.String())
	if detail == "" {
		detail = stdout
	}
	if deadline.Err() != nil {
		return stdout, detail, -1, fmt.Errorf("unable to execute systemctl %s: %w", strings.Join(args, " "), deadline.Err())
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return stdout, detail, 0, nil
	case errors.As(err, &exit):
		return stdout, detail, exit.ExitCode(), nil
	default:
		return stdout, detail, -1, fmt.Errorf("unable to execute systemctl %s: %w", strings.Join(args, " "), err)
	}
}

func (systemctl Systemctl) Checked(ctx context.Context, timeout time.Duration, args ...string) error {
	_, output, code, err := systemctl.Run(ctx, timeout, []string(args)...)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("systemctl %s failed: %s", strings.Join(args, " "), output)
	}
	return nil
}
