package nassetup

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

const (
	protectedInputFailure = "Command failed after receiving protected standard input"
	protectedInputTimeout = "Command timed out after receiving protected standard input"
)

// osRunner executes real processes. Secret stdin goes through cmdexec, which
// moves it over a pipe and wipes it; everything else uses nascommon.RunCommand.
type osRunner struct{ maxOutput int }

func (r osRunner) Exec(argv []string, opts RunOpts) (Completed, error) {
	if opts.Input == nil {
		result, err := nascommon.RunCommand(argv, nascommon.RunOptions{
			Timeout:        opts.Timeout,
			HasInput:       opts.HasInputText,
			Input:          opts.InputText,
			Env:            opts.Env,
			MaxOutputBytes: r.maxOutput,
			NoCapture:      opts.NoCapture,
		})
		if err != nil {
			return Completed{}, err
		}
		return Completed{Stdout: result.Stdout, Stderr: result.Stderr, ReturnCode: result.ReturnCode}, nil
	}
	words := make([]cmdexec.Arg, 0, len(argv)-1)
	for _, word := range argv[1:] {
		words = append(words, cmdexec.Word(word))
	}
	command := cmdexec.New(cmdexec.Program(argv[0]), words...).WithStdin(*opts.Input).WithTerminationGroup().
		Stdout(cmdexec.Capture).Stderr(cmdexec.Discard)
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	result, err := cmdexec.NewOS().Run(ctx, command)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return Completed{Stderr: protectedInputTimeout, ReturnCode: 124}, nil
	case err != nil:
		return Completed{}, err
	case result.Code != 0:
		return Completed{Stderr: protectedInputFailure, ReturnCode: result.Code}, nil
	}
	return Completed{Stdout: string(result.Stdout)}, nil
}

// promptNoEcho reads one secret line from the controlling terminal with
// echo disabled.
func promptNoEcho(label string) (secret.Secret, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return secret.Secret{}, setupErrorf("Unable to read %s: no controlling terminal", label)
	}
	defer tty.Close()
	fd := int(tty.Fd())
	state, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return secret.Secret{}, setupErrorf("Unable to read %s: %v", label, err)
	}
	silent := *state
	silent.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &silent); err != nil {
		return secret.Secret{}, setupErrorf("Unable to read %s: %v", label, err)
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, state) }()
	_, _ = tty.WriteString(label + ": ")
	defer func() { _, _ = tty.WriteString("\n") }()
	raw := readLine(tty)
	defer clear(raw)
	return setupconfig.NormalizeSecretLine(raw, label)
}

func readLine(file *os.File) []byte {
	// Growing would leave partial copies of the secret behind.
	buffer := make([]byte, 0, 4*4099)
	one := make([]byte, 1)
	defer clear(one)
	for len(buffer) < cap(buffer) {
		n, err := file.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				break
			}
			buffer = append(buffer, one[0])
		}
		if err != nil {
			break
		}
	}
	return buffer
}
