package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
	"github.com/TheDirepack/Nix-nas/go/internal/v2store"
)

const (
	guardCompleted         = "completed"
	guardFailed            = "failed"
	guardCancelled         = "cancelled"
	guardCollected         = "collected"
	defaultGuardUnit       = "nas-v2-apply-rollback"
	defaultGuardDirectory  = "/run/nas-control/rollback-guard"
	minimumRollbackSeconds = 600
	guardApplyUnit         = "nas-managed-services-reconcile.service"
	guardOrphaned          = "orphaned-before-timer"
)

type guardLive struct {
	IsActive    bool   `json:"isActive"`
	IsFailed    bool   `json:"isFailed"`
	LoadState   string `json:"loadState"`
	ActiveState string `json:"activeState"`
	SubState    string `json:"subState"`
	Result      string `json:"result"`
	Job         string `json:"job,omitempty"`
	Invocation  string `json:"invocationId,omitempty"`
}

func (live guardLive) active() bool {
	return live.IsActive || live.ActiveState == "active" || live.ActiveState == "activating" ||
		live.ActiveState == "deactivating" || live.ActiveState == "reloading" || (live.Job != "" && live.Job != "0")
}

func (live guardLive) absent() bool {
	return live.LoadState == "not-found" && live.ActiveState == "inactive" && !live.active() && !live.failed()
}

func (live guardLive) failed() bool {
	return live.IsFailed || live.ActiveState == "failed"
}

type guardRecord struct {
	SchemaVersion          int        `json:"schemaVersion"`
	Unit                   string     `json:"unit"`
	Timer                  string     `json:"timer"`
	Service                string     `json:"service"`
	State                  string     `json:"state"`
	RollbackCommand        []string   `json:"rollbackCommand"`
	TimeoutSeconds         int        `json:"timeoutSeconds,omitempty"`
	TimerPending           bool       `json:"timerPending,omitempty"`
	RollbackTimeoutSeconds int        `json:"rollbackTimeoutSeconds,omitempty"`
	ArmedAt                string     `json:"armedAt"`
	UpdatedAt              string     `json:"updatedAt"`
	CollectedAt            string     `json:"collectedAt,omitempty"`
	Detail                 string     `json:"detail,omitempty"`
	Live                   *guardLive `json:"live,omitempty"`
	PID                    int        `json:"pid,omitempty"`
	ExitCode               *int       `json:"exitCode,omitempty"`
	OutputTail             *string    `json:"outputTail,omitempty"`
	PriorState             string     `json:"priorState,omitempty"`
	PriorExitCode          *int       `json:"priorExitCode,omitempty"`
}

type rollbackGuard struct {
	unit, directory, systemctl string
	expectedArmedAt            string
}

func (guard rollbackGuard) timer() string   { return guard.unit + ".timer" }
func (guard rollbackGuard) service() string { return guard.unit + ".service" }
func (guard rollbackGuard) path() string    { return filepath.Join(guard.directory, guard.unit+".json") }

func guardTime() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func normalizeGuardUnit(unit string) (string, error) {
	if len(unit) > 128 {
		return "", errors.New("guard unit name is empty or too long")
	}
	switch extension := filepath.Ext(unit); extension {
	case ".timer", ".service":
		unit = strings.TrimSuffix(unit, extension)
	}
	if !v2request.SafeSystemdUnitToken(unit) || unit == "." || unit == ".." {
		return "", fmt.Errorf("unsafe guard unit name: %q", unit)
	}
	return unit, nil
}

func (guard rollbackGuard) read() (*guardRecord, error) {
	raw, err := readReconcileFile(guard.path(), false)
	if err != nil || raw == nil {
		return nil, err
	}
	var current /*@@@*/ guardRecord
	err = json.Unmarshal(raw, &current)
	if err != nil {
		return nil, fmt.Errorf("guard state is corrupt: %s: %w", guard.path(), err)
	}
	if current.SchemaVersion != 1 || current.Unit != guard.unit || current.State == "" {
		return nil, fmt.Errorf("guard state is corrupt: %s", guard.path())
	}
	return &current, nil
}

func (guard rollbackGuard) write(record *guardRecord) error {
	record.UpdatedAt = guardTime()
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	if err := writeReconcileState(guard.path(), append( /*@ perm(1/2), @*/ raw, '\n')); err != nil {
		return fmt.Errorf("unable to persist guard state %s: %w", guard.path(), err)
	}
	return nil
}

// @ func recordAction(record *guardRecord) error

// @ requires fn != nil && fn implements recordAction
func (guard rollbackGuard) transaction(fn func(*guardRecord) error) (err error) {
	// @ share err
	lock /*@@@*/, err := v2store.Lock(guard.path(), -1)
	if err != nil {
		return err
	}
	defer closeInto(&err, lock)
	record, err := guard.read()
	if err != nil {
		return err
	}
	return fn(record) /*@ as recordAction @*/
}

func (guard rollbackGuard) describe(ctx context.Context, unit string) (guardLive, error) {
	systemctl := reconcileSystemctl(guard.systemctl)
	var details guardLive
	_, _, active, err := systemctl.run(ctx, 30*time.Second, "is-active", unit)
	if err != nil {
		return details, err
	}
	_, _, failed, err := systemctl.run(ctx, 30*time.Second, "is-failed", unit)
	if err != nil {
		return details, err
	}
	raw, detail, status, err := systemctl.run(ctx, 30*time.Second, "show", unit,
		"-p", "LoadState", "-p", "ActiveState", "-p", "SubState", "-p", "Result", "-p", "Job", "-p", "InvocationID")
	if err != nil {
		return details, err
	}
	details = guardLive{IsActive: active == 0, IsFailed: failed == 0,
		LoadState: "unknown", ActiveState: "unknown", SubState: "unknown"}
	for _, line := range strings.Split(raw, "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch strings.TrimSpace(key) {
		case "LoadState":
			details.LoadState = strings.TrimSpace(value)
		case "ActiveState":
			details.ActiveState = strings.TrimSpace(value)
		case "SubState":
			details.SubState = strings.TrimSpace(value)
		case "Result":
			details.Result = strings.TrimSpace(value)
		case "Job":
			details.Job = strings.TrimSpace(value)
		case "InvocationID":
			details.Invocation = strings.TrimSpace(value)
		}
	}
	if status != 0 && details.LoadState != "not-found" {
		return details, fmt.Errorf("unable to observe guard unit %s: %s", unit, detail)
	}
	return details, nil
}

type guardObservation struct {
	Timer     guardLive `json:"timerLive"`
	Service   guardLive `json:"-"`
	ApplyLive bool      `json:"applyInvocationActive"`
	Condition string    `json:"condition"`
}

func (guard rollbackGuard) observe(ctx context.Context, record *guardRecord) (guardObservation, error) {
	var observed guardObservation
	var err error
	observed.Timer, err = guard.describe(ctx, guard.timer())
	if err != nil {
		return observed, err
	}
	observed.Service, err = guard.describe(ctx, guard.service())
	if err != nil {
		return observed, err
	}
	if record == nil || record.State != v2request.RollbackArmed {
		return observed, nil
	}
	if suffix, managed := strings.CutPrefix(guard.unit, defaultGuardUnit+"-"); managed && len(suffix) == 12 {
		owner, err := guard.describe(ctx, guardApplyUnit)
		if err != nil {
			return observed, err
		}
		invocation := strings.ReplaceAll(owner.Invocation, "-", "")
		observed.ApplyLive = owner.active() && len(invocation) == 32 && strings.HasPrefix(invocation, suffix)
		if owner.active() && len(invocation) != 32 {
			observed.Condition = "apply-owner-unknown"
			return observed, nil
		}
	}
	armedAt, parsed := time.Parse(time.RFC3339Nano, record.ArmedAt)
	budgetValid := parsed == nil && record.TimeoutSeconds > 0 && int64(record.TimeoutSeconds) <= math.MaxInt64/int64(time.Second)-30
	switch {
	case observed.Service.active() || observed.Service.failed():
		observed.Condition = "rollback-service-present"
	case record.TimerPending && observed.Timer.absent() && observed.Service.absent() && !observed.ApplyLive:
		observed.Condition = guardOrphaned
	case budgetValid && !time.Now().Before(armedAt.Add(time.Duration(record.TimeoutSeconds)*time.Second)):
		observed.Condition = "deadline-exceeded"
	case budgetValid && observed.ApplyLive && observed.Timer.active():
		observed.Condition = "apply-within-budget"
	case observed.Timer.active():
		observed.Condition = "timer-armed"
	default:
		observed.Condition = "timer-unconfirmed"
	}
	return observed, nil
}

func (guard rollbackGuard) terminalError(state string) error {
	switch state {
	case v2request.RollbackClaimed:
		return fmt.Errorf("rollback already claimed/running for guard: %s", guard.unit)
	case guardCompleted, guardFailed:
		return fmt.Errorf("rollback already %s for guard: %s", state, guard.unit)
	case guardCancelled, guardCollected:
		return fmt.Errorf("guard already %s: %s", state, guard.unit)
	default:
		return fmt.Errorf("guard is not armed (state=%s): %s", state, guard.unit)
	}
}

func normalizedRollbackCommand(command []string) ([]string, error) {
	if len(command) == 0 {
		return nil, errors.New("rollback command must not be empty")
	}
	pinned, err := syspath.NewAbs(command[0])
	if err != nil {
		return nil, fmt.Errorf("rollback executable must be an absolute safe path: %w", err)
	}
	command[0] = pinned.String()
	for _, arg := range command {
		if !v2request.SafeDirectiveValue(arg) {
			return nil, errors.New("rollback command contains a forbidden control character")
		}
	}
	return command, nil
}

func (guard rollbackGuard) startedRecord(command []string) *guardRecord {
	return &guardRecord{SchemaVersion: 1, Unit: guard.unit, Timer: guard.timer(), Service: guard.service(),
		RollbackCommand: command, ArmedAt: guardTime()}
}

func (guard rollbackGuard) firedArguments(executable string, seconds int, armedAt string, rollback []string) []string {
	timeout := seconds + 30
	if timeout < minimumRollbackSeconds {
		timeout = minimumRollbackSeconds
	}
	return append( /*@ perm(1/2), @*/ []string{executable, "guard", "--state-dir", guard.directory, "--systemctl", guard.systemctl,
		"--unit", guard.unit, "fired", "--armed-at", armedAt, "--rollback-timeout", strconv.Itoa(timeout), "--"}, rollback...)
}

func (guard rollbackGuard) arm(ctx context.Context, seconds int, systemdRun, executable string, command []string) (map[string]any, error) {
	// @ share command, ctx, executable, guard, seconds, systemdRun
	if seconds <= 0 || int64(seconds) > math.MaxInt64/int64(time.Second)-30 {
		return nil, errors.New("guard timeout must be a positive integer within the supported duration")
	}
	err := guard.transaction(func(prior *guardRecord) error {
		observed /*@@@*/, err := guard.observe(ctx, prior)
		if err != nil {
			return err
		}
		if prior != nil {
			switch prior.State {
			case v2request.RollbackArmed:
				if observed.Condition != guardOrphaned {
					return fmt.Errorf("guard already armed (%s): %s", observed.Condition, guard.unit)
				}
			case v2request.RollbackClaimed:
				return fmt.Errorf("guard already active (state=%s): %s", prior.State, guard.unit)
			case guardCompleted, guardFailed:
				return fmt.Errorf("unresolved prior guard outcome (state=%s): %s; collect it first", prior.State, guard.unit)
			case guardCancelled, guardCollected:
			default:
				return guard.terminalError(prior.State)
			}
		}
		if observed.Service.active() {
			return fmt.Errorf("rollback service is already active: %s", guard.service())
		}
		if observed.Service.failed() {
			return fmt.Errorf("rollback service already failed before guard arming: %s", guard.service())
		}
		if observed.Timer.active() || observed.Timer.failed() {
			return fmt.Errorf("rollback timer is already armed: %s", guard.timer())
		}
		record /*@@@*/ := guard.startedRecord(command)
		record.State, record.TimeoutSeconds, record.TimerPending = v2request.RollbackArmed, seconds, true
		if err := guard.write(record); err != nil {
			return err
		}
		args := []string{"--unit=" + guard.unit, fmt.Sprintf("--on-active=%ds", seconds),
			"--timer-property=AccuracySec=1s", "--collect", "--quiet", "--"}
		output, status, err := guardCommand(ctx, 30*time.Second, systemdRun, append( /*@ perm(1/2), @*/ args, guard.firedArguments(executable, seconds, record.ArmedAt, command)...)...)
		if err != nil {
			return fmt.Errorf("unable to arm rollback timer %s: %w", guard.timer(), err)
		}
		if status != 0 {
			return fmt.Errorf("unable to arm rollback timer %s: %s", guard.timer(), output)
		}
		record.TimerPending = false
		return guard.write(record)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "armed": true, "unit": guard.unit, "timer": guard.timer(),
		"state": v2request.RollbackArmed, "stateDir": guard.directory, "timeoutSeconds": seconds, "rollbackCommand": command}, nil
}

func (guard rollbackGuard) cancel(ctx context.Context) (map[string]any, error) {
	// @ share ctx, guard
	err := guard.transaction(func(record *guardRecord) error {
		// @ share record
		if record == nil {
			return fmt.Errorf("no durable guard state for %s; refusing to report success from unit activity alone", guard.unit)
		}
		if record.State != v2request.RollbackArmed {
			return guard.terminalError(record.State)
		}
		check := func /*@ checkLiveState @*/ () error {
			live /*@@@*/, err := guard.describe(ctx, guard.service())
			if err != nil {
				return err
			}
			if live.active() {
				return fmt.Errorf("rollback service already started before guard cancellation: %s", guard.service())
			}
			if live.failed() {
				record.State, record.Detail, record.Live = guardFailed, "cancel observed failed rollback service", &live
				return errors.Join(guard.terminalError(guardFailed), guard.write(record))
			}
			return nil
		}
		err := check() /*@ as checkLiveState @*/
		if err != nil {
			return err
		}
		_, detail, code, err := reconcileSystemctl(guard.systemctl).run(ctx, 30*time.Second, "stop", guard.timer())
		if err != nil {
			return err
		}
		if code != 0 {
			timer, err := guard.describe(ctx, guard.timer())
			if err != nil {
				return err
			}
			if timer.active() {
				return fmt.Errorf("unable to cancel rollback timer %s: %s", guard.timer(), detail)
			}
		}
		// Stop can collect the transient timer, but a started service must still win.
		err = check() /*@ as checkLiveState @*/
		if err != nil {
			return err
		}
		record.State = guardCancelled
		return guard.write(record)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "armed": false, "unit": guard.unit, "timer": guard.timer(), "state": guardCancelled}, nil
}

func guardCommand(ctx context.Context, duration time.Duration, executable string, args ...string) (string, int, error) {
	binary, err := syspath.NewAbs(executable)
	if err != nil {
		return "", 127, err
	}
	deadline, cancel := context.WithTimeout(ctx, duration)
	defer cancel()                                                           /*@ as context.CancelSpec @*/
	cmd := exec.CommandContext(deadline, binary.String(), []string(args)...) // #nosec G204 G702 -- pinned timer tool or armed rollback argv
	cmd.WaitDelay = time.Second
	var output /*@@@*/ validatorDiagnostic
	cmd.Stderr, cmd.Stdout = &output, &output
	err = cmd.Run()
	value := strings.TrimSpace(output.String())
	if deadline.Err() != nil {
		return value, 124, deadline.Err()
	}
	var exit /*@@@*/ *exec.ExitError
	if errors.As(err, &exit) {
		return value, exit.ExitCode(), nil
	}
	if err != nil {
		return value, 127, err
	}
	return value, 0, nil
}

func (guard rollbackGuard) fire(ctx context.Context, seconds int, command []string, recoveryHook bool) (map[string]any, error) {
	return guard.fireWithClaimWriter(ctx, seconds, command, recoveryHook, guard.write)
}

// @ requires persistClaim != nil && persistClaim implements recordAction
func (guard rollbackGuard) fireWithClaimWriter(ctx context.Context, seconds int, command []string, recoveryHook bool, persistClaim func(*guardRecord) error) (map[string]any, error) {
	// @ share guard, command, seconds, persistClaim
	if seconds < minimumRollbackSeconds || int64(seconds) > math.MaxInt64/int64(time.Second) {
		return nil, errors.New("rollback timeout must be at least 600 seconds and within the supported duration")
	}
	var claimed /*@@@*/ bool
	outcome /*@@@*/ := ""
	err := guard.transaction(func(record *guardRecord) error {
		present, matches := record != nil, false
		if present {
			if guard.expectedArmedAt != "" && guard.expectedArmedAt != record.ArmedAt {
				// A transient timer from an earlier arming attempt cannot claim this one.
				outcome = "superseded"
				return nil
			}
			outcome = record.State
			matches = slices.Equal(record.RollbackCommand, command)
		}
		next, selected := v2request.ClaimRollback(present, outcome, matches, recoveryHook)
		if !selected {
			switch outcome {
			case guardCancelled, guardCompleted, guardFailed, guardCollected:
				return nil
			case v2request.RollbackArmed:
				return errors.New("rollback command differs from the armed guard")
			default:
				return guard.terminalError(outcome)
			}
		}
		if record == nil {
			// The failure hook can arrive before arming finishes.
			record = guard.startedRecord(command)
			record.Detail = "timer fired without prior armed record"
		} else {
			if record.TimeoutSeconds < 0 || int64(record.TimeoutSeconds) > math.MaxInt64/int64(time.Second)-30 {
				return errors.New("invalid armed transaction timeout")
			}
			if record.TimeoutSeconds+30 > seconds {
				seconds = record.TimeoutSeconds + 30
			}
		}
		record.State, record.PID, record.RollbackTimeoutSeconds = next, os.Getpid(), seconds
		claimed = true
		return persistClaim(record) /*@ as recordAction @*/
	})
	if !v2request.RollbackExecutionAllowed(claimed, err == nil) {
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "unit": guard.unit, "state": outcome, "ranRollback": false}, nil
	}
	output /*@@@*/, exitCode /*@@@*/, execution := guardCommand(ctx, time.Duration(seconds)*time.Second, command[0], command[1:]...)
	if execution != nil {
		if exitCode == 124 {
			output = fmt.Sprintf("rollback timed out or was cancelled after %ds: %v", seconds, execution)
		} else {
			output = execution.Error()
		}
	}
	outcome = guardCompleted
	if exitCode != 0 {
		outcome = guardFailed
	}
	err = guard.transaction(func(record *guardRecord) error {
		if record == nil || record.State != v2request.RollbackClaimed || record.PID != os.Getpid() {
			return errors.New("durable rollback claim changed before recording its outcome")
		}
		record.State, record.ExitCode, record.OutputTail = outcome, &exitCode, &output
		return guard.write(record)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": exitCode == 0, "unit": guard.unit, "state": outcome, "exitCode": exitCode, "ranRollback": true}, nil
}

func (guard rollbackGuard) collect(ctx context.Context) (map[string]any, error) {
	// @ share ctx, guard
	prior /*@@@*/ := ""
	err := guard.transaction(func(record *guardRecord) error {
		if record == nil {
			return fmt.Errorf("no durable guard state for %s", guard.unit)
		}
		prior = record.State
		switch prior {
		case v2request.RollbackClaimed:
			return fmt.Errorf("cannot collect active guard (state=%s): %s", prior, guard.unit)
		case guardCollected:
			return guard.terminalError(prior)
		case v2request.RollbackArmed, guardCancelled, guardCompleted, guardFailed:
		default:
			return guard.terminalError(prior)
		}
		observed /*@@@*/, err := guard.observe(ctx, record)
		if err != nil {
			return err
		}
		if (prior == v2request.RollbackArmed && observed.Condition != guardOrphaned) || observed.Service.active() {
			return fmt.Errorf("cannot collect guard (state=%s, condition=%s): %s", prior, observed.Condition, guard.unit)
		}
		if observed.Timer.active() {
			if err := reconcileSystemctl(guard.systemctl).checked(ctx, 30*time.Second, "stop", guard.timer()); err != nil {
				return err
			}
		}
		if observed.Condition == guardOrphaned {
			record.Detail = guardOrphaned
		}
		record.PriorState, record.PriorExitCode = prior, record.ExitCode
		record.State, record.CollectedAt = guardCollected, guardTime()
		return guard.write(record)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "unit": guard.unit, "state": guardCollected, "priorState": prior}, nil
}

func (guard rollbackGuard) status(ctx context.Context) (any, error) {
	var snapshot /*@@@*/ *guardRecord
	var observed /*@@@*/ guardObservation
	if err := guard.transaction(func(record *guardRecord) error {
		snapshot = record
		current /*@@@*/, err := guard.observe(ctx, record)
		observed = current
		return err
	}); err != nil {
		return nil, err
	}
	type statusResult struct {
		*guardRecord
		guardObservation
		OK       bool      `json:"ok"`
		Live     guardLive `json:"live"`
		StateDir string    `json:"stateDir"`
	}
	if snapshot == nil {
		return map[string]any{"ok": true, "unit": guard.unit, "state": nil, "live": observed.Service, "timerLive": observed.Timer, "stateDir": guard.directory}, nil
	}
	return statusResult{guardRecord: snapshot, guardObservation: observed, Live: observed.Service, OK: true, StateDir: guard.directory}, nil
}

func (guard rollbackGuard) command(ctx context.Context, args []string, stderr io.Writer) (any, error) {
	verb := args[0]
	switch verb {
	case "arm", "fired":
		flags := flag.NewFlagSet(verb, flag.ContinueOnError)
		flags.SetOutput(stderr)
		seconds /*@@@*/, launcher /*@@@*/ := int(minimumRollbackSeconds), ""
		recoveryHook := false
		if verb == "arm" {
			flags.IntVar(&seconds, "timeout", 60, "guard timer in seconds")
			flags.StringVar(&launcher, "systemd-run", "", "pinned systemd-run executable")
		} else {
			flags.IntVar(&seconds, "rollback-timeout", minimumRollbackSeconds, "rollback budget in seconds")
			flags.BoolVar(&recoveryHook, "recovery-hook", false, "claim the rollback when no armed record exists (failure hook only)")
			flags.StringVar(&guard.expectedArmedAt, "armed-at", "", "arming attempt associated with the transient timer")
		}
		if err := flags.Parse(args[1:]); err != nil {
			return nil, err
		}
		rollback, err := normalizedRollbackCommand(flags.Args())
		if err != nil {
			return nil, err
		}
		if verb == "fired" {
			return guard.fire(ctx, seconds, rollback, recoveryHook)
		}
		executable, err := os.Executable()
		if err != nil {
			return nil, err
		}
		return guard.arm(ctx, seconds, launcher, executable, rollback)
	case "cancel", "collect", "status":
		if len(args) != 1 {
			return nil, fmt.Errorf("guard %s takes no arguments", verb)
		}
		switch verb {
		case "cancel":
			return guard.cancel(ctx)
		case "collect":
			return guard.collect(ctx)
		default:
			return guard.status(ctx)
		}
	default:
		return nil, fmt.Errorf("unknown rollback guard action %q", verb)
	}
}

func runRollbackGuard(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("guard", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var guard /*@@@*/ rollbackGuard
	flags.StringVar(&guard.unit, "unit", defaultGuardUnit, "guard unit")
	flags.StringVar(&guard.systemctl, "systemctl", "", "pinned systemctl executable")
	flags.StringVar(&guard.directory, "state-dir", defaultGuardDirectory, "guard state directory")
	if err := flags.Parse(args); err != nil || flags.NArg() == 0 {
		return 2
	}
	unit, err := normalizeGuardUnit(guard.unit)
	if err == nil {
		guard.unit = unit
		guard.directory, err = backupPath(guard.directory, "guard state directory")
	}
	if err == nil {
		err = os.MkdirAll(guard.directory, 0o700)
	}
	if err == nil {
		err = ensureRealDirectory(guard.directory)
	}
	var result any
	if err == nil {
		if flags.Arg(0) != "fired" {
			guard.systemctl, err = backupPath(guard.systemctl, "guard systemctl executable")
		}
	}
	if err == nil {
		result, err = guard.command(ctx, flags.Args(), stderr)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 guard: %v\n", err)
		return 1
	}
	if fields, ok := result.(map[string]any); ok && flags.Arg(0) == "fired" && fields["state"] == guardFailed {
		return 1
	}
	return 0
}
