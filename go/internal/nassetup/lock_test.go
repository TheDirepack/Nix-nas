package nassetup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

// useRealLock points the real appliance lock at a temporary directory.
func useRealLock(t *testing.T, s *Setup) {
	t.Helper()
	previous := oplock.OperationRoot
	oplock.OperationRoot = filepath.Join(t.TempDir(), "operations")
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "1")
	_ = os.Unsetenv(oplock.CoordinationTokenEnv)
	t.Cleanup(func() { oplock.OperationRoot = previous })
	s.Acquire = func(action string, classes []string, blocking bool, fn func() error) error {
		return oplock.WithOperation(action, classes, oplock.Options{Blocking: blocking}, func(oplock.ActiveOperation) error { return fn() })
	}
	s.CoordinationToken = oplock.CurrentCoordinationToken
}

func TestRealWorkerAcquiresTheFlockAfterNonbindingAdmission(t *testing.T) {
	f := newJobFixture(t, validRequest(), validSecrets)
	useRealLock(t, f.s)
	ticket, err := oplock.ReserveOperation("first-start-v2", OperationClasses)
	mustOK(t, err)
	request := validRequest()
	request["reservationToken"] = ticket.Token
	encoded, _ := json.Marshal(request)
	mustOK(t, os.WriteFile(f.request, encoded, 0o600))
	var observed oplock.State
	f.s.RunFirstRun = func(args FirstRunArgs) (*setupReport, error) {
		err := f.s.Acquire("first-start-v2", OperationClasses, false, func() error {
			token, err := oplock.CurrentCoordinationToken()
			if err != nil {
				return err
			}
			if err := oplock.ValidateCoordinationToken(token, OperationClasses); err != nil {
				return err
			}
			observed, err = oplock.OperationState()
			return err
		})
		report := completedReport("c")
		return &report, err
	}
	_, err = f.s.RunFirstStartJob(f.request, f.password)
	mustOK(t, err)
	if len(observed.Active) != 1 || observed.Active[0].Action != "first-start-v2" || strings.Join(observed.BusyClasses, ",") != "appliance,first-start,identity,runtime,secrets,state,storage,update" {
		t.Fatalf("%+v", observed)
	}
	after, err := oplock.OperationState()
	mustOK(t, err)
	if len(after.BusyClasses) != 0 {
		t.Fatalf("the lock must be released: %+v", after)
	}
	if document := readJSON(t, f.jobPath()); document["status"] != "complete" {
		t.Fatalf("%v", document)
	}
	for _, path := range []string{f.request, f.password} {
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("%s must be deleted", path)
		}
	}
}

func TestRealWorkerFailsClosedIfAnotherOwnerWinsAfterAdmission(t *testing.T) {
	f := newJobFixture(t, validRequest(), validSecrets)
	useRealLock(t, f.s)
	ticket, err := oplock.ReserveOperation("first-start-v2", OperationClasses)
	mustOK(t, err)
	request := validRequest()
	request["reservationToken"] = ticket.Token
	encoded, _ := json.Marshal(request)
	mustOK(t, os.WriteFile(f.request, encoded, 0o600))
	competing, err := oplock.Acquire("competing-operation", []string{"appliance"}, oplock.Options{})
	mustOK(t, err)
	defer competing.Release()
	// The competitor is another process: it does not leak its token into ours.
	_ = os.Unsetenv(oplock.CoordinationTokenEnv)
	mutated := false
	f.s.RunFirstRun = func(FirstRunArgs) (*setupReport, error) {
		err := f.s.Acquire("first-start-v2", OperationClasses, false, func() error { mutated = true; return nil })
		return nil, err
	}
	_, err = f.s.RunFirstStartJob(f.request, f.password)
	mustErr(t, err, "Another privileged operation conflicts")
	if mutated {
		t.Fatal("no mutation may run without the lock")
	}
	state, err := oplock.OperationState()
	mustOK(t, err)
	if len(state.Active) != 1 || state.Active[0].Action != "competing-operation" {
		t.Fatalf("%+v", state)
	}
	if document := readJSON(t, f.jobPath()); document["status"] != "failed" {
		t.Fatalf("%v", document)
	}
	for _, path := range []string{f.request, f.password} {
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("%s must be deleted", path)
		}
	}
}
