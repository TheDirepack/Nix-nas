package nassecrets

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/config"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/txn"
)

func TestActivationReportsSignalAndNativeStepExit(t *testing.T) {
	app := App{}
	ctx := context.Background()
	step := &txn.StepError{Code: 42}
	if got := app.report(ctx, step); got != 42 {
		t.Fatalf("native step exit = %v, want 42", got)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if got := app.report(stopped, step); got != ExitTerminate {
		t.Fatalf("cancelled exit = %v, want %v", got, ExitTerminate)
	}
	interrupted, signal := context.WithCancelCause(ctx)
	signal(&SignalExit{Code: ExitInterrupt})
	if got := app.report(interrupted, step); got != ExitInterrupt {
		t.Fatalf("interrupted exit = %v, want %v", got, ExitInterrupt)
	}
}

type stateReader struct {
	cmdexec.Runner
	result cmdexec.Result
	err    error
}

func (r stateReader) RunRoot(_ context.Context, _ cmdexec.Privileged) (cmdexec.Result, error) {
	return r.result, r.err
}

func TestV2StartUnitsFailsClosedOnNativeReadError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "systemd-state.json")
	app := App{S: &config.Settings{V2SystemdState: syspath.MustAbs(path)}}
	if units, err := app.v2StartUnits(context.Background()); err != nil || units != nil {
		t.Fatalf("optional missing V2 state: %v, %v", units, err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, reader := range []stateReader{
		{err: errors.New("native read failed")},
		{result: cmdexec.Result{Code: 1}},
	} {
		app.R = reader
		if units, err := app.v2StartUnits(context.Background()); err == nil || units != nil {
			t.Fatalf("native read failure did not reject activation: %v, %v", units, err)
		}
	}
}

func TestActivationLockRefusesConcurrentAndMissingParent(t *testing.T) {
	dir := t.TempDir()
	app := App{S: &config.Settings{LockFile: syspath.MustAbs(filepath.Join(dir, "nas-secrets.lock"))}}
	lock, err := app.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if second, err := app.lock(); err == nil || second != nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("concurrent activation was not rejected: %v, %v", second, err)
	}
	app.S.LockFile = syspath.MustAbs(filepath.Join(dir, "missing", "nas-secrets.lock"))
	if second, err := app.lock(); err == nil || second != nil {
		t.Fatalf("unavailable lock parent was accepted: %v, %v", second, err)
	}
}

func TestDirectLinkAndReadinessRemoval(t *testing.T) {
	dir := t.TempDir()
	target := syspath.MustAbs(filepath.Join(dir, "environment"))
	link := syspath.MustAbs(filepath.Join(dir, "unlocked-environment"))
	if err := os.WriteFile(target.String(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a := App{}
	ctx := context.Background()
	if err := a.replaceLink(ctx, target, link); err != nil {
		t.Fatal(err)
	}
	if !a.rootTest(ctx, "-L", link) || !a.rootTest(ctx, "-f", link) || !a.rootTest(ctx, "-e", target) {
		t.Fatal("unexpected link or status probe")
	}
	if err := a.removeFile(ctx, link); err != nil {
		t.Fatal(err)
	}
	if !a.rootTest(ctx, "-f", target) || a.rootTest(ctx, "-e", link) {
		t.Fatal("unlink did not preserve the target")
	}
}

func TestDirectOutpostInstallRefusesAnUnavailableDestination(t *testing.T) {
	dir := t.TempDir()
	source := syspath.MustAbs(filepath.Join(dir, "outpost-token"))
	dest := syspath.MustAbs(filepath.Join(dir, "missing", "outpost-token"))
	if err := os.WriteFile(source.String(), []byte("fixture"), 0o400); err != nil {
		t.Fatal(err)
	}
	a := App{}
	if err := a.installOutpost(context.Background(), source, dest); !os.IsNotExist(err) {
		t.Fatalf("missing destination parent: %v", err)
	}
	if data, err := os.ReadFile(source.String()); err != nil || string(data) != "fixture" {
		t.Fatal("a failed token install changed the source")
	}
}
