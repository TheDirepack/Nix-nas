package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

func TestRollbackClaimWriteFailurePreventsExecution(t *testing.T) {
	ctx := context.Background()
	guard := rollbackGuard{unit: "test-recovery", directory: t.TempDir()}
	marker := filepath.Join(guard.directory, "ran")
	command := []string{"/bin/sh", "-c", "touch \"$1\"", "rollback", marker}
	armed := guard.startedRecord(command)
	armed.State = v2request.RollbackArmed
	if err := guard.write(armed); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("injected claim write failure")
	if _, err := guard.fireWithClaimWriter(ctx, minimumRollbackSeconds, command, func(record *guardRecord) error {
		if record.State != v2request.RollbackClaimed {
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
	if err != nil || persisted == nil || persisted.State != v2request.RollbackArmed {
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
				record.State = v2request.RollbackArmed
				if err := guard.write(record); err != nil {
					t.Fatal(err)
				}
			}
			writing, release := make(chan struct{}), make(chan struct{})
			first := make(chan error, 1)
			go func() {
				_, err := guard.fireWithClaimWriter(ctx, minimumRollbackSeconds, command, func(record *guardRecord) error {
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
				result, _ := guard.fire(ctx, minimumRollbackSeconds, command)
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
