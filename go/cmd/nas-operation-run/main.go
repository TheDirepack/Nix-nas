// Command nas-operation-run runs a command while holding the NAS appliance mutation lock.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

const (
	exitBusy         = 75
	exitParentFailed = 76
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func fail(stderr io.Writer, usage bool, message string) int {
	if usage {
		fmt.Fprint(stderr, usageText)
		fmt.Fprintf(stderr, "%s: error: %s\n", prog, message)
		return 2
	}
	fmt.Fprintf(stderr, "%s: %s\n", prog, message)
	return 1
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, usage := parseArgs(args)
	if usage != nil {
		if usage.help {
			fmt.Fprint(stdout, helpText)
			return 0
		}
		return fail(stderr, true, usage.message)
	}
	token := os.Getenv(oplock.CoordinationTokenEnv)

	if opts.validateCurrent {
		if len(opts.command) > 0 {
			return fail(stderr, true, "--validate-current does not accept a command")
		}
		if token == "" {
			fmt.Fprintf(stderr, "%s: no parent operation coordination token is present\n", prog)
			return exitParentFailed
		}
		if err := oplock.ValidateCoordinationToken(token, opts.classes); err != nil {
			return reportValidation(stderr, err)
		}
		return 0
	}

	if !opts.hasAction || opts.action == "" {
		return fail(stderr, true, "--action is required when launching a command")
	}
	command := opts.command
	if len(command) > 0 && command[0] == "--" {
		command = command[1:]
	}
	if len(command) == 0 {
		return fail(stderr, true, "a command is required after --")
	}
	environment := os.Environ()

	if token != "" {
		if err := oplock.ValidateCoordinationToken(token, opts.classes); err != nil {
			return reportValidation(stderr, err)
		}
		return invoke(stderr, command, environment, opts.forwardTermination)
	}

	operation, err := oplock.Acquire(opts.action, opts.classes, oplock.Options{})
	if err != nil {
		var busy *oplock.OperationBusyError
		if errors.As(err, &busy) {
			fmt.Fprintf(stderr, "%s: %s\n", prog, busy)
			return exitBusy
		}
		return fail(stderr, false, err.Error())
	}
	defer operation.Release()
	environment = setEnv(environment, oplock.CoordinationTokenEnv, operation.Active.CoordinationToken)
	return invoke(stderr, command, environment, opts.forwardTermination)
}

func reportValidation(stderr io.Writer, err error) int {
	var busy *oplock.OperationBusyError
	if errors.As(err, &busy) {
		fmt.Fprintf(stderr, "%s: %s\n", prog, busy)
		return exitParentFailed
	}
	return fail(stderr, false, err.Error())
}

func setEnv(environment []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(environment)+1)
	for _, entry := range environment {
		if !strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return append(out, prefix+value)
}

// lookPath resolves name against the child's PATH, as Python's Popen does.
func lookPath(name string, environment []string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	search := "/bin:/usr/bin"
	for _, entry := range environment {
		if value, ok := strings.CutPrefix(entry, "PATH="); ok {
			search = value
		}
	}
	for _, dir := range strings.Split(search, ":") {
		if dir == "" {
			dir = "."
		}
		candidate := dir + "/" + name
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", &os.PathError{Op: "exec", Path: name, Err: syscall.ENOENT}
}

func invoke(stderr io.Writer, command, environment []string, forward bool) int {
	path, err := lookPath(command[0], environment)
	if err != nil {
		return fail(stderr, false, err.Error())
	}
	cmd := &exec.Cmd{
		Path: path, Args: command, Env: environment,
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
	}

	var mu sync.Mutex
	var pending os.Signal
	started := false
	var signals chan os.Signal
	if forward {
		signals = make(chan os.Signal, 8)
		signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
		defer signal.Stop(signals)
		go func() {
			for sig := range signals {
				mu.Lock()
				if started {
					_ = cmd.Process.Signal(sig)
				} else {
					pending = sig
				}
				mu.Unlock()
			}
		}()
	}

	mu.Lock()
	if err := cmd.Start(); err != nil {
		mu.Unlock()
		return fail(stderr, false, err.Error())
	}
	started = true
	if pending != nil {
		_ = cmd.Process.Signal(pending)
	}
	mu.Unlock()

	_ = cmd.Wait()
	state := cmd.ProcessState
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return (256 - int(status.Signal())) & 0xff
	}
	return state.ExitCode()
}
