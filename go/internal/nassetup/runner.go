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
	protectedFailure = "Command failed while handling protected input or output"
	protectedTimeout = "Command timed out while handling protected input or output"
)

// osRunner executes real processes. Secret stdin and stdout go through cmdexec,
// which moves them over pipes and wipes them; everything else uses
// nascommon.RunCommand.
type osRunner struct{ maxOutput int }

func (r osRunner) Exec(argv []string, opts RunOpts) (Completed, error) {
	if opts.Input == nil && !opts.SecretOutput {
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
	command := cmdexec.New(cmdexec.Program(argv[0]), words...).WithTerminationGroup().
		Stdout(cmdexec.Capture).Stderr(cmdexec.Discard)
	if opts.Input != nil {
		command = command.WithStdin(*opts.Input)
	} else {
		// Without secret input there is nothing on stderr to protect.
		command = command.Stderr(cmdexec.Capture)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var output secret.Secret
	var result cmdexec.Result
	var err error
	if opts.SecretOutput {
		output, result, err = cmdexec.NewOS().RunSecret(ctx, command)
	} else {
		result, err = cmdexec.NewOS().Run(ctx, command)
	}
	if err != nil || result.Code != 0 {
		output.Destroy()
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return Completed{Stderr: protectedTimeout, ReturnCode: 124}, nil
	case err != nil:
		return Completed{}, err
	case result.Code != 0 && opts.Input == nil:
		return Completed{Stderr: string(result.Stderr), ReturnCode: result.Code}, nil
	case result.Code != 0:
		return Completed{Stderr: protectedFailure, ReturnCode: result.Code}, nil
	}
	return Completed{Stdout: string(result.Stdout), Secret: output}, nil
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
