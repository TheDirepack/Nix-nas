// Command nas-operation-run runs a command while holding the NAS appliance mutation lock.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/oplockrule"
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
	opts, err := parseArgs(args)
	if errors.Is(err, flag.ErrHelp) {
		printHelp(stdout)
		return 0
	}
	if err != nil {
		return fail(stderr, true, err.Error())
	}
	if opts.backup {
		return fail(stderr, false, becomeBackup(stderr, opts.command).Error())
	}
	token := os.Getenv(oplock.CoordinationTokenEnv)
	command := opts.command
	switch oplockrule.Decide(opts.validateCurrent, len(command) > 0, token != "", opts.action != "", len(command) > 0) {
	case oplockrule.PlanCommandNotAllowed:
		return fail(stderr, true, "--validate-current does not accept a command")
	case oplockrule.PlanNoParent:
		fmt.Fprintf(stderr, "%s: no parent operation coordination token is present\n", prog)
		return exitParentFailed
	case oplockrule.PlanValidate:
		if err := oplock.ValidateCoordinationToken(token, opts.classes); err != nil {
			return reportValidation(stderr, err)
		}
		return 0
	case oplockrule.PlanNeedAction:
		return fail(stderr, true, "--action is required when launching a command")
	case oplockrule.PlanNeedCommand:
		return fail(stderr, true, "a command is required after --")
	case oplockrule.PlanInherit:
		if err := oplock.ValidateCoordinationToken(token, opts.classes); err != nil {
			return reportValidation(stderr, err)
		}
		return invoke(stderr, command, oplockrule.ReplaceEnv(os.Environ(), oplock.CoordinationTokenEnv, token), opts.forwardTermination)
	case oplockrule.PlanAcquire:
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
	environment := oplockrule.ReplaceEnv(os.Environ(), oplock.CoordinationTokenEnv, operation.Active.CoordinationToken)
	code := invoke(stderr, command, environment, opts.forwardTermination)
	if code == 0 {
		operation.Ended(nil)
	} else {
		operation.Ended(errors.New("the command failed"))
	}
	return code
}

// becomeBackup replaces this process, so systemd supervises the backup itself
// and the lock ends with it. It returns only when that fails.
func becomeBackup(stderr io.Writer, command []string) error {
	path, err := lookPath(command[0], os.Environ())
	if err != nil {
		return err
	}
	lock, err := oplock.HoldForBackup(context.Background(), func(message string) {
		fmt.Fprintf(stderr, "%s: %s\n", prog, message)
	})
	if err != nil {
		return err
	}
	defer lock.Close()
	return syscall.Exec(path, command, os.Environ()) // #nosec G204 -- the unit names the command
}

func reportValidation(stderr io.Writer, err error) int {
	var busy *oplock.OperationBusyError
	if errors.As(err, &busy) {
		fmt.Fprintf(stderr, "%s: %s\n", prog, busy)
		return exitParentFailed
	}
	return fail(stderr, false, err.Error())
}

// lookPath resolves name against the child's PATH.
func lookPath(name string, environment []string) (string, error) {
	candidates, direct := oplockrule.Candidates(name, environment)
	if direct {
		return candidates[0], nil
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 { // #nosec G703 -- candidates come from the child's PATH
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
