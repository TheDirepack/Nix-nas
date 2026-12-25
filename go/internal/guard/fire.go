package guard

import (
	"context"
	"errors"
	"fmt"
	"github.com/TheDirepack/Nix-nas/go/internal/applyrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"math"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

func guardCommand(ctx context.Context, duration time.Duration, executable string, args ...string) (string, int, error) {
	binary, err := syspath.NewAbs(executable)
	if err != nil {
		return "", 127, err
	}
	deadline, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	cmd := exec.CommandContext(deadline, binary.String(), []string(args)...) // #nosec G204 G702 -- pinned timer tool or armed rollback argv
	cmd.WaitDelay = time.Second
	var output nativetool.Output
	cmd.Stderr, cmd.Stdout = &output, &output
	err = cmd.Run()
	value := strings.TrimSpace(output.String())
	if deadline.Err() != nil {
		return value, 124, deadline.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return value, exit.ExitCode(), nil
	}
	if err != nil {
		return value, 127, err
	}
	return value, 0, nil
}

func (guard Guard) Fire(ctx context.Context, seconds int, command []string, recoveryHook bool) (map[string]any, error) {
	return guard.fireWithClaimWriter(ctx, seconds, command, recoveryHook, guard.write)
}

func (guard Guard) fireWithClaimWriter(ctx context.Context, seconds int, command []string, recoveryHook bool, persistClaim func(*guardRecord) error) (map[string]any, error) {
	if seconds < MinimumRollbackSeconds || int64(seconds) > math.MaxInt64/int64(time.Second) {
		return nil, errors.New("rollback timeout must be at least 600 seconds and within the supported duration")
	}
	var claimed bool
	outcome := ""
	err := guard.transaction(func(record *guardRecord) error {
		present, matches := record != nil, false
		if present {
			if applyrule.Superseded(guard.ExpectedArmedAt, record.ArmedAt) {
				// A transient timer from an earlier arming attempt cannot claim this one.
				outcome = "superseded"
				return nil
			}
			outcome = record.State
			matches = slices.Equal(record.RollbackCommand, command)
		}
		next, selected := applyrule.ClaimRollback(present, outcome, matches, recoveryHook)
		if !selected {
			switch outcome {
			case applyrule.RollbackCancelled, applyrule.RollbackCompleted, applyrule.RollbackFailed, applyrule.RollbackCollected:
				return nil
			case applyrule.RollbackArmed:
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
		return persistClaim(record)
	})
	if !applyrule.RollbackExecutionAllowed(claimed, err == nil) {
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "unit": guard.unit, "state": outcome, "ranRollback": false}, nil
	}
	output, exitCode, execution := guardCommand(ctx, time.Duration(seconds)*time.Second, command[0], command[1:]...)
	if execution != nil {
		if exitCode == 124 {
			output = fmt.Sprintf("rollback timed out or was cancelled after %ds: %v", seconds, execution)
		} else {
			output = execution.Error()
		}
	}
	outcome = applyrule.RollbackCompleted
	if exitCode != 0 {
		outcome = applyrule.RollbackFailed
	}
	err = guard.transaction(func(record *guardRecord) error {
		if record == nil || record.State != applyrule.RollbackClaimed || record.PID != os.Getpid() {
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
