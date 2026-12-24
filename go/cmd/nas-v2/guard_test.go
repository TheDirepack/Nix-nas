package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/guardrule"
)

func guardTestSystemctl(t *testing.T, guard rollbackGuard, timer, service, apply string) string {
	t.Helper()
	for name, properties := range map[string]string{guard.timer(): timer, guard.service(): service, guardApplyUnit: apply} {
		if err := os.WriteFile(filepath.Join(guard.directory, name), []byte(properties), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctl := filepath.Join(guard.directory, "systemctl")
	if err := os.WriteFile(ctl, []byte(`#!/bin/sh
case "$1" in
    is-active) exit 3 ;;
    is-failed) exit 1 ;;
    show) exec cat "${0%/*}/$2" ;;
    *) exit 9 ;;
esac
`), 0o700); err != nil {
		t.Fatal(err)
	}
	return ctl
}

func guardTestNoop(t *testing.T, directory string) string {
	t.Helper()
	noop := filepath.Join(directory, "noop")
	if err := os.WriteFile(noop, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return noop
}

const guardMissingUnit = "LoadState=not-found\nActiveState=inactive\n"

func TestInterruptedGuardCanBeCollectedOrRearmed(t *testing.T) {
	for _, collect := range []bool{false, true} {
		name := "rearm"
		if collect {
			name = "collect"
		}
		t.Run(name, func(t *testing.T) {
			guard := rollbackGuard{unit: "test-recovery", directory: t.TempDir()}
			guard.systemctl = guardTestSystemctl(t, guard, guardMissingUnit, guardMissingUnit, guardMissingUnit)
			command := []string{"/bin/false"}
			old := guard.startedRecord(command)
			old.State, old.TimerPending, old.TimeoutSeconds = guardrule.RollbackArmed, true, 60
			if err := guard.write(old); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if collect {
				result, err := guard.collect(ctx)
				if err != nil || result["state"] != guardCollected || result["priorState"] != guardrule.RollbackArmed {
					t.Fatalf("collect = %v, %v", result, err)
				}
			}
			noop := guardTestNoop(t, guard.directory)
			if _, err := guard.arm(ctx, 60, noop, noop, command); err != nil {
				t.Fatal(err)
			}
			current, err := guard.read()
			if err != nil || current == nil || current.TimerPending || current.ArmedAt == old.ArmedAt {
				t.Fatalf("rearmed record = %v, %v", current, err)
			}
			guard.expectedArmedAt = old.ArmedAt
			if result, err := guard.fire(ctx, minimumRollbackSeconds, command, false); err != nil || result["state"] != "superseded" || result["ranRollback"] != false {
				t.Fatalf("old timer fired against replacement: %v, %v", result, err)
			}
		})
	}
}

func TestGuardPreservesLiveAndUnconfirmedTimerState(t *testing.T) {
	const invocation = "0123456789abcdef0123456789abcdef"
	const activeTimer = "LoadState=loaded\nActiveState=active\n"
	const startingService = "LoadState=loaded\nActiveState=inactive\nJob=42\n"
	const activeApply = "LoadState=loaded\nActiveState=activating\nInvocationID=" + invocation + "\n"
	for _, tc := range []struct {
		name, timer, service, apply, want string
		pending, expired                  bool
	}{
		{"live apply", activeTimer, guardMissingUnit, activeApply, "apply-within-budget", false, false},
		{"expired apply", activeTimer, guardMissingUnit, activeApply, "deadline-exceeded", false, true},
		{"arming owner still live", guardMissingUnit, guardMissingUnit, activeApply, "timer-unconfirmed", true, false},
		{"queued rollback", guardMissingUnit, startingService, guardMissingUnit, "rollback-service-present", true, false},
		{"timer acknowledged then vanished", guardMissingUnit, guardMissingUnit, guardMissingUnit, "timer-unconfirmed", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guard := rollbackGuard{unit: defaultGuardUnit + "-" + invocation[:12], directory: t.TempDir()}
			guard.systemctl = guardTestSystemctl(t, guard, tc.timer, tc.service, tc.apply)
			command := []string{"/bin/false"}
			record := guard.startedRecord(command)
			record.State, record.TimeoutSeconds, record.TimerPending = guardrule.RollbackArmed, 60, tc.pending
			if tc.expired {
				record.ArmedAt = time.Now().Add(-time.Hour).Format(time.RFC3339Nano)
			}
			if err := guard.write(record); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			observed, err := guard.observe(ctx, record)
			if err != nil || observed.Condition != tc.want {
				t.Fatalf("observed = %+v, %v, want %s", observed, err, tc.want)
			}
			if result, err := guard.collect(ctx); err == nil {
				t.Fatalf("collected unresolved guard: %v", result)
			}
			noop := guardTestNoop(t, guard.directory)
			if result, err := guard.arm(ctx, 60, noop, noop, command); err == nil {
				t.Fatalf("replaced unresolved guard: %v", result)
			}
		})
	}
}

func TestRollbackClaimWriteFailurePreventsExecution(t *testing.T) {
	ctx := context.Background()
	guard := rollbackGuard{unit: "test-recovery", directory: t.TempDir()}
	marker := filepath.Join(guard.directory, "ran")
	command := []string{"/bin/sh", "-c", "touch \"$1\"", "rollback", marker}
	armed := guard.startedRecord(command)
	armed.State = guardrule.RollbackArmed
	if err := guard.write(armed); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("injected claim write failure")
	if _, err := guard.fireWithClaimWriter(ctx, minimumRollbackSeconds, command, true, func(record *guardRecord) error {
		if record.State != guardrule.RollbackClaimed {
			t.Errorf("attempted to persist state %q", record.State)
		}
		return failed
	}); !errors.Is(err, failed) {
		t.Fatalf("error = %v, want claim write failure", err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback ran without a durable claim: %v", err)
	}
	persisted, err := guard.read()
	if err != nil || persisted == nil || persisted.State != guardrule.RollbackArmed {
		t.Fatalf("record after failed claim = %v, %v", persisted, err)
	}
}

func TestCompetingRollbackCallsExecuteOnce(t *testing.T) {
	ctx := context.Background()
	for _, initial := range []string{"absent", "armed"} {
		t.Run(initial, func(t *testing.T) {
			guard := rollbackGuard{unit: "test-recovery", directory: t.TempDir()}
			marker := filepath.Join(guard.directory, "ran")
			command := []string{"/bin/sh", "-c", "printf x >> \"$1\"", "rollback", marker}
			if initial == "armed" {
				record := guard.startedRecord(command)
				record.State = guardrule.RollbackArmed
				if err := guard.write(record); err != nil {
					t.Fatal(err)
				}
			}
			writing, release := make(chan struct{}), make(chan struct{})
			first := make(chan error, 1)
			go func() {
				_, err := guard.fireWithClaimWriter(ctx, minimumRollbackSeconds, command, true, func(record *guardRecord) error {
					close(writing)
					<-release
					return guard.write(record)
				})
				first <- err
			}()
			select {
			case <-writing:
			case err := <-first:
				t.Fatalf("first invocation never attempted to persist its claim: %v", err)
			}
			second := make(chan bool, 1)
			go func() {
				result, _ := guard.fire(ctx, minimumRollbackSeconds, command, true)
				second <- result["ranRollback"] == true
			}()
			close(release)
			if err := <-first; err != nil {
				t.Fatal(err)
			}
			if <-second {
				t.Fatal("competing recovery executed a second time")
			}
			payload, err := os.ReadFile(marker)
			if err != nil || string(payload) != "x" {
				t.Fatalf("rollback executions = %q, %v", payload, err)
			}
		})
	}
}

func TestStaleTimerWithoutRecordDoesNotRollBack(t *testing.T) {
	guard := rollbackGuard{unit: "test-recovery", directory: t.TempDir()}
	marker := filepath.Join(guard.directory, "ran")
	command := []string{"/bin/sh", "-c", "touch \"$1\"", "rollback", marker}
	if result, err := guard.fire(context.Background(), minimumRollbackSeconds, command, false); err == nil {
		t.Fatalf("stale timer = %v, want a not-armed error", result)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale timer ran the rollback: %v", err)
	}
	if record, err := guard.read(); err != nil || record != nil {
		t.Fatalf("stale timer left a record: %v, %v", record, err)
	}
}
