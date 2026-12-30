// Package nativetool runs the pinned native programs with a time limit and bounded output.
package nativetool

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type Output struct {
	Buffer    bytes.Buffer
	limit     int
	truncated bool
}

func (out *Output) String() string { return out.Buffer.String() }

func (out *Output) Write(data []byte) (int, error) {
	limit := out.limit
	if limit == 0 {
		limit = 4000
	}
	n := min(len(data), max(0, limit-out.Buffer.Len()))
	out.truncated = out.truncated || n != len(data)
	_, _ = out.Buffer.Write(data[:n])
	return len(data), nil
}

// Capture runs a prepared command with bounded diagnostics. It refuses to
// return partial successful output to structured-data parsers.
func Capture(cmd *exec.Cmd, limit int) (stdout []byte, stderr string, err error) {
	output, diagnostic := Output{limit: limit}, Output{}
	cmd.Stdout, cmd.Stderr = &output, &diagnostic
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	if err == nil && output.truncated {
		err = fmt.Errorf("command output exceeds %d bytes", limit)
	}
	return output.Buffer.Bytes(), diagnostic.String(), err
}

func Validate(ctx context.Context, binary, label, dir string, env []string, args ...string) error {
	pinned, err := syspath.NewAbs(binary)
	if err != nil {
		return fmt.Errorf("native validator must be an absolute safe path: %w", err)
	}
	deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(deadline, pinned.String(), []string(args)...) // #nosec G204 G702 -- pinned validator and private staged file paths
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), env...)
	cmd.WaitDelay = time.Second
	var diagnostic Output
	cmd.Stdout, cmd.Stderr = &diagnostic, &diagnostic
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", label, err, strings.TrimSpace(diagnostic.String()))
	}
	return nil
}

func Wait(parent context.Context, interval time.Duration) {
	tick, cancel := context.WithTimeout(parent, interval)
	defer cancel()
	<-tick.Done()
}
