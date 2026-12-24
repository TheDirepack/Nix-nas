package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TheDirepack/Nix-nas/go/internal/applyrule"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type Guard struct {
	unit, directory, systemctl string
	ExpectedArmedAt            string
}

func (guard Guard) timer() string { return guard.unit + ".timer" }

func (guard Guard) service() string { return guard.unit + ".service" }

func (guard Guard) path() string { return filepath.Join(guard.directory, guard.unit+".json") }

func normalizeUnit(unit string) (string, error) {
	if len(unit) > 128 {
		return "", errors.New("guard unit name is empty or too long")
	}
	switch extension := filepath.Ext(unit); extension {
	case ".timer", ".service":
		unit = strings.TrimSuffix(unit, extension)
	}
	if !nativerule.SafeSystemdUnitToken(unit) || unit == "." || unit == ".." {
		return "", fmt.Errorf("unsafe guard unit name: %q", unit)
	}
	return unit, nil
}

func (guard Guard) read() (*guardRecord, error) {
	raw, err := statefile.Read(guard.path(), false)
	if err != nil || raw == nil {
		return nil, err
	}
	var current guardRecord
	err = json.Unmarshal(raw, &current)
	if err != nil {
		return nil, fmt.Errorf("guard state is corrupt: %s: %w", guard.path(), err)
	}
	if current.SchemaVersion != 1 || current.Unit != guard.unit || current.State == "" {
		return nil, fmt.Errorf("guard state is corrupt: %s", guard.path())
	}
	return &current, nil
}

func (guard Guard) write(record *guardRecord) error {
	record.UpdatedAt = now()
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	if err := statefile.WritePrivate(guard.path(), append(raw, '\n')); err != nil {
		return fmt.Errorf("unable to persist guard state %s: %w", guard.path(), err)
	}
	return nil
}

func (guard Guard) transaction(fn func(*guardRecord) error) (err error) {
	lock, err := desiredstate.Lock(guard.path(), -1)
	if err != nil {
		return err
	}
	defer statefile.CloseInto(&err, lock)
	record, err := guard.read()
	if err != nil {
		return err
	}
	return fn(record)
}

func (guard Guard) describe(ctx context.Context, unit string) (liveUnit, error) {
	systemctl := nativetool.Systemctl(guard.systemctl)
	var details liveUnit
	_, _, active, err := systemctl.Run(ctx, 30*time.Second, "is-active", unit)
	if err != nil {
		return details, err
	}
	_, _, failed, err := systemctl.Run(ctx, 30*time.Second, "is-failed", unit)
	if err != nil {
		return details, err
	}
	raw, detail, status, err := systemctl.Run(ctx, 30*time.Second, "show", unit,
		"-p", "LoadState", "-p", "ActiveState", "-p", "SubState", "-p", "Result", "-p", "Job", "-p", "InvocationID")
	if err != nil {
		return details, err
	}
	details = liveUnit{IsActive: active == 0, IsFailed: failed == 0,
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

func (guard Guard) terminalError(state string) error {
	switch state {
	case applyrule.RollbackClaimed:
		return fmt.Errorf("rollback already claimed/running for guard: %s", guard.unit)
	case applyrule.RollbackCompleted, applyrule.RollbackFailed:
		return fmt.Errorf("rollback already %s for guard: %s", state, guard.unit)
	case applyrule.RollbackCancelled, applyrule.RollbackCollected:
		return fmt.Errorf("guard already %s: %s", state, guard.unit)
	default:
		return fmt.Errorf("guard is not armed (state=%s): %s", state, guard.unit)
	}
}

func NormalizeCommand(command []string) ([]string, error) {
	if len(command) == 0 {
		return nil, errors.New("rollback command must not be empty")
	}
	pinned, err := syspath.NewAbs(command[0])
	if err != nil {
		return nil, fmt.Errorf("rollback executable must be an absolute safe path: %w", err)
	}
	command[0] = pinned.String()
	for _, arg := range command {
		if !nativerule.SafeDirectiveValue(arg) {
			return nil, errors.New("rollback command contains a forbidden control character")
		}
	}
	return command, nil
}

func (guard Guard) startedRecord(command []string) *guardRecord {
	return &guardRecord{SchemaVersion: 1, Unit: guard.unit, Timer: guard.timer(), Service: guard.service(),
		RollbackCommand: command, ArmedAt: now()}
}

func (guard Guard) firedArguments(executable string, seconds int, armedAt string, rollback []string) []string {
	timeout := seconds + 30
	if timeout < MinimumRollbackSeconds {
		timeout = MinimumRollbackSeconds
	}
	return append([]string{executable, "guard", "--state-dir", guard.directory, "--systemctl", guard.systemctl,
		"--unit", guard.unit, "fired", "--armed-at", armedAt, "--rollback-timeout", strconv.Itoa(timeout), "--"}, rollback...)
}

func (guard Guard) Arm(ctx context.Context, seconds int, systemdRun, executable string, command []string) (map[string]any, error) {
	if seconds <= 0 || int64(seconds) > math.MaxInt64/int64(time.Second)-30 {
		return nil, errors.New("guard timeout must be a positive integer within the supported duration")
	}
	err := guard.transaction(func(prior *guardRecord) error {
		observed, err := guard.observe(ctx, prior)
		if err != nil {
			return err
		}
		state := ""
		if prior != nil {
			state = prior.State
		}
		switch applyrule.ArmGuard(prior != nil, state, observed.Condition == applyrule.Orphaned,
			observed.Service.active(), observed.Service.failed(), observed.Timer.active() || observed.Timer.failed()) {
		case applyrule.GuardOK: // no earlier guard can act
		case applyrule.FaultState:
			switch state {
			case applyrule.RollbackArmed:
				return fmt.Errorf("guard already armed (%s): %s", observed.Condition, guard.unit)
			case applyrule.RollbackClaimed:
				return fmt.Errorf("guard already active (state=%s): %s", state, guard.unit)
			case applyrule.RollbackCompleted, applyrule.RollbackFailed:
				return fmt.Errorf("unresolved prior guard outcome (state=%s): %s; collect it first", state, guard.unit)
			default:
				return guard.terminalError(state)
			}
		case applyrule.FaultServiceActive:
			return fmt.Errorf("rollback service is already active: %s", guard.service())
		case applyrule.FaultServiceFailed:
			return fmt.Errorf("rollback service already failed before guard arming: %s", guard.service())
		case applyrule.FaultTimer:
			return fmt.Errorf("rollback timer is already armed: %s", guard.timer())
		}
		record := guard.startedRecord(command)
		record.State, record.TimeoutSeconds, record.TimerPending = applyrule.RollbackArmed, seconds, true
		if err := guard.write(record); err != nil {
			return err
		}
		args := []string{"--unit=" + guard.unit, fmt.Sprintf("--on-active=%ds", seconds),
			"--timer-property=AccuracySec=1s", "--collect", "--quiet", "--"}
		output, status, err := guardCommand(ctx, 30*time.Second, systemdRun, append(args, guard.firedArguments(executable, seconds, record.ArmedAt, command)...)...)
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
		"state": applyrule.RollbackArmed, "stateDir": guard.directory, "timeoutSeconds": seconds, "rollbackCommand": command}, nil
}

func (guard Guard) Cancel(ctx context.Context) (map[string]any, error) {
	err := guard.transaction(func(record *guardRecord) error {
		if record == nil {
			return fmt.Errorf("no durable guard state for %s; refusing to report success from unit activity alone", guard.unit)
		}
		check := func() error {
			live, err := guard.describe(ctx, guard.service())
			if err != nil {
				return err
			}
			switch applyrule.CancelGuard(record.State, live.active(), live.failed()) {
			case applyrule.FaultServiceActive:
				return fmt.Errorf("rollback service already started before guard cancellation: %s", guard.service())
			case applyrule.FaultServiceFailed:
				record.State, record.Detail, record.Live = applyrule.RollbackFailed, "cancel observed failed rollback service", &live
				return errors.Join(guard.terminalError(applyrule.RollbackFailed), guard.write(record))
			case applyrule.GuardOK:
				return nil
			case applyrule.FaultState, applyrule.FaultTimer: // reported below
			}
			return guard.terminalError(record.State)
		}
		err := check()
		if err != nil {
			return err
		}
		_, detail, code, err := nativetool.Systemctl(guard.systemctl).Run(ctx, 30*time.Second, "stop", guard.timer())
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
		err = check()
		if err != nil {
			return err
		}
		record.State = applyrule.RollbackCancelled
		return guard.write(record)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "armed": false, "unit": guard.unit, "timer": guard.timer(), "state": applyrule.RollbackCancelled}, nil
}

func (guard Guard) Collect(ctx context.Context) (map[string]any, error) {
	prior := ""
	err := guard.transaction(func(record *guardRecord) error {
		if record == nil {
			return fmt.Errorf("no durable guard state for %s", guard.unit)
		}
		prior = record.State
		observed, err := guard.observe(ctx, record)
		if err != nil {
			return err
		}
		orphaned := observed.Condition == applyrule.Orphaned
		if fault := applyrule.CollectGuard(prior, orphaned, observed.Service.active()); fault != applyrule.GuardOK {
			switch {
			case fault == applyrule.FaultState && prior == applyrule.RollbackClaimed:
				return fmt.Errorf("cannot collect active guard (state=%s): %s", prior, guard.unit)
			case fault == applyrule.FaultState && prior != applyrule.RollbackArmed:
				return guard.terminalError(prior)
			}
			return fmt.Errorf("cannot collect guard (state=%s, condition=%s): %s", prior, observed.Condition, guard.unit)
		}
		if observed.Timer.active() {
			if err := nativetool.Systemctl(guard.systemctl).Checked(ctx, 30*time.Second, "stop", guard.timer()); err != nil {
				return err
			}
		}
		if orphaned {
			record.Detail = applyrule.Orphaned
		}
		record.PriorState, record.PriorExitCode = prior, record.ExitCode
		record.State, record.CollectedAt = applyrule.RollbackCollected, now()
		return guard.write(record)
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "unit": guard.unit, "state": applyrule.RollbackCollected, "priorState": prior}, nil
}

func (guard Guard) Status(ctx context.Context) (any, error) {
	var snapshot *guardRecord
	var observed observation
	if err := guard.transaction(func(record *guardRecord) error {
		snapshot = record
		current, err := guard.observe(ctx, record)
		observed = current
		return err
	}); err != nil {
		return nil, err
	}
	type statusResult struct {
		*guardRecord
		observation
		OK       bool     `json:"ok"`
		Live     liveUnit `json:"live"`
		StateDir string   `json:"stateDir"`
	}
	if snapshot == nil {
		return map[string]any{"ok": true, "unit": guard.unit, "state": nil, "live": observed.Service, "timerLive": observed.Timer, "stateDir": guard.directory}, nil
	}
	return statusResult{guardRecord: snapshot, observation: observed, Live: observed.Service, OK: true, StateDir: guard.directory}, nil
}

// Open returns the guard of a unit and creates its state directory.
func Open(unit, directory, systemctl string) (*Guard, error) {
	unit, err := normalizeUnit(unit)
	if err != nil {
		return nil, err
	}
	directory, err = statefile.SafePath(directory, "guard state directory")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	if err := statefile.EnsureRealDirectory(directory); err != nil {
		return nil, err
	}
	return &Guard{unit: unit, directory: directory, systemctl: systemctl}, nil
}
