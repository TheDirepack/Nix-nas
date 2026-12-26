package osupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

const usage = `Usage: nas-update [OPTIONS]

Validate and optionally deploy the reviewed flake revision in NAS_CONFIG_DIR.
With --sync it fast-forwards to the configured upstream branch. It never edits
flake inputs or dependency pins itself; Renovate and CI own those changes.
A running backup ends first: the command waits up to two hours for it.

Options:
  --sync        Fetch the configured Git upstream and fast-forward only.
                The fetched revision is still fully evaluated and built.
  --apply       Test, health-check, and switch to the reviewed generation.
  --non-interactive
                Do not prompt before activation.
  --allow-inactive-protected-stack
                Permit --apply while KeePassXC-gated services are stopped.
                Settings cannot be captured then, and the Authentik database only
                if PostgreSQL runs. A rollback leaves the others as they are.
  --allow-local-health-only
                Advanced recovery override: persist after local-only health checks.
                Without it, the probe of nas.update.externalProbeCommand or an
                administrator (--keep) decides.
  --keep        Keep the new system. An update without a probe waits 15 minutes
                for this answer, and returns to the previous system without it.
                Give it from another device, to show that you reach the NAS.
  --acknowledge-recovery
                Close an update that was interrupted or not rolled back, after
                you checked the NAS. It changes nothing else.
  --status      Inspect the protected configuration checkout without building.
  --json        Emit machine-readable status; valid only with --status.
  -h, --help    Show this help.
`

// Exit statuses that callers know, apart from 1 and 2.
const (
	exitRollbackFailed = 70
	exitBusy           = 75
	exitParentFailed   = 76
)

// lockAction is the name of the operation in the lock.
const lockAction = "nas-update"

// waitForBackup is how long an update waits for a running backup. A backup that
// comes due during the update waits for the update.
const waitForBackup = 2 * time.Hour

// exitError ends the command with a status of its own.
type exitError struct {
	code    int
	message string
}

func (e *exitError) Error() string { return e.message }

func exitCode(err error) int {
	var exit *exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.code
	}
	return 1
}

type options struct {
	sync, apply, nonInteractive, allowInactive, localHealthOnly bool
	acknowledge, keep, status, json, help                       bool
}

func parseArgs(args []string) (options, error) {
	var opts options
	flags := map[string]*bool{
		"--sync": &opts.sync, "--apply": &opts.apply, "--non-interactive": &opts.nonInteractive,
		"--allow-inactive-protected-stack": &opts.allowInactive, "--allow-local-health-only": &opts.localHealthOnly,
		"--acknowledge-recovery": &opts.acknowledge, "--keep": &opts.keep, "--status": &opts.status, "--json": &opts.json,
		"-h": &opts.help, "--help": &opts.help,
	}
	for _, arg := range args {
		flag := flags[arg]
		if flag == nil {
			return opts, &exitError{2, "Unknown option: " + arg + "\n" + strings.TrimSuffix(usage, "\n")}
		}
		*flag = true
		if opts.help {
			return opts, nil
		}
	}
	if opts.json && !opts.status {
		return opts, &exitError{2, "--json requires --status."}
	}
	if opts.acknowledge && (opts.apply || opts.sync || opts.status) {
		return opts, &exitError{2, "--acknowledge-recovery cannot be combined with another operation."}
	}
	if opts.keep && len(args) != 1 {
		return opts, &exitError{2, "--keep cannot be combined with another option."}
	}
	return opts, nil
}

// updater is one run of the command.
type updater struct {
	config
	opts           options
	arguments      string
	stdin          io.Reader
	stdout, stderr io.Writer
	environment    []string
	// terminal is asked at the start: a closed terminal no longer counts as one.
	terminal bool

	// ctx ends when a signal asks the command to stop; its cause names it.
	ctx context.Context
	// protected says that the protected services ran when the update began.
	protected bool
	// broken are the applications that were down before the update.
	broken map[string]bool
	// kept says that an administrator keeps the new system.
	kept bool
}

// Run executes the command and returns its exit status.
func Run(args []string, lookup Lookup, stdin io.Reader, stdout, stderr io.Writer) int {
	return run(args, lookup, stdin, stdout, stderr, os.Geteuid(), nil)
}

func run(args []string, lookup Lookup, stdin io.Reader, stdout, stderr io.Writer, uid int, adjust func(*config)) int {
	err := func() error {
		opts, err := parseArgs(args)
		if err != nil {
			return err
		}
		if opts.help {
			_, err := io.WriteString(stdout, usage)
			return err
		}
		if uid != 0 {
			return errors.New("Run nas-update as root.")
		}
		cfg, err := configFrom(lookup)
		if err != nil {
			return err
		}
		if adjust != nil {
			adjust(&cfg)
		}
		u := &updater{config: cfg, opts: opts, arguments: strings.Join(args, " "), stdin: stdin, stdout: stdout, stderr: stderr, ctx: context.Background(), terminal: isTerminal(stderr)}
		if opts.status {
			u.setEnvironment()
			return u.status()
		}
		if opts.keep {
			return u.keep()
		}
		return u.locked()
	}()
	if err != nil && err.Error() != "" {
		fmt.Fprintln(stderr, err)
	}
	return exitCode(err)
}

// setEnvironment keeps the settings of the caller away from Git and Nix.
func (u *updater) setEnvironment() {
	u.environment = append(os.Environ(), "HOME=/var/empty", "XDG_CACHE_HOME="+u.cacheDir,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0")
}

// locked runs everything that changes something, or that shares the build
// directory, as one operation of the appliance.
func (u *updater) locked() (err error) {
	class := "update"
	if u.opts.apply || u.opts.sync || u.opts.acknowledge {
		class = "appliance"
	}
	nested := os.Getenv(oplock.CoordinationTokenEnv) != ""
	operation, err := oplock.Acquire(lockAction, []string{class}, oplock.Options{
		WaitForBackup: waitForBackup,
		Target:        u.arguments,
		Record:        class == "appliance",
		Notice:        func(message string) { fmt.Fprintln(os.Stderr, message) },
	})
	var busy *oplock.OperationBusyError
	switch {
	case errors.As(err, &busy) && nested:
		return &exitError{exitParentFailed, busy.Error()}
	case errors.As(err, &busy):
		return &exitError{exitBusy, busy.Error()}
	case err != nil:
		return err
	}
	defer func() {
		operation.Ended(err)
		operation.Release()
	}()
	// The children inherit the coordination token from here.
	u.setEnvironment()
	if err := os.MkdirAll(u.stateRoot, 0o700); err != nil {
		return err
	}
	// An update that was killed leaves its question behind.
	if err := statefile.Remove(u.questionPath()); err != nil {
		return err
	}
	if u.opts.acknowledge {
		return u.acknowledge()
	}
	stop := u.watchSignals()
	defer stop()
	return u.deploy()
}

// watchSignals makes a signal end the running step instead of the process, so
// that a rollback can follow.
func (u *updater) watchSignals() (stop func()) {
	ctx, cancel := context.WithCancelCause(context.Background())
	u.ctx = ctx
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE)
	go func() {
		for received := range signals {
			if number, ok := received.(syscall.Signal); ok && number != syscall.SIGPIPE {
				cancel(&exitError{128 + int(number), "Stopped by the signal \"" + number.String() + "\"."})
			}
		}
	}()
	return func() {
		signal.Stop(signals)
		cancel(nil)
	}
}

func (u *updater) say(format string, args ...any)  { fmt.Fprintf(u.stdout, format+"\n", args...) }
func (u *updater) warn(format string, args ...any) { fmt.Fprintf(u.stderr, format+"\n", args...) }
