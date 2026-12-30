package nassecrets

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/config"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/txn"
)

func TestActivationOutcomeReportsCompletedEarlyFailureAndRollback(t *testing.T) {
	var report, diagnostic bytes.Buffer
	app := App{
		S:       &config.Settings{LockFile: syspath.MustAbs(filepath.Join(t.TempDir(), "missing", "lock"))},
		Outcome: &report,
		Err:     &diagnostic,
	}
	if status := app.Activate(context.Background(), RuntimeMode{}, FromStdin); status == ExitOK {
		t.Fatal("missing lock parent unexpectedly succeeded")
	}
	if got := report.String(); got != "pre-transaction\ncomplete\n" {
		t.Fatalf("early failure report %q", got)
	}
	for _, tc := range []struct {
		rollback txn.RolledBack
		want     string
	}{
		{txn.RolledBack{Status: 71, Complete: true}, "rolled-back\n"},
		{txn.RolledBack{Status: 125}, "rollback-incomplete\n"},
	} {
		report.Reset()
		if got := app.finish(tc.rollback); got != tc.rollback.Status {
			t.Fatalf("status changed: %v", got)
		}
		if got := report.String(); got != tc.want {
			t.Fatalf("rollback report %q, want %q", got, tc.want)
		}
	}
}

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

func TestStatusReportsAnUnreadableDatabase(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read the database regardless of file mode")
	}
	root := t.TempDir()
	path := filepath.Join(root, "database.kdbx")
	if err := os.WriteFile(path, nil, 0); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	app := App{S: &config.Settings{Database: syspath.MustAbs(path), SecretRoot: syspath.MustAbs(root)}, Out: &out, Err: &diag}
	if code := app.Run(t.Context(), CmdStatus); code != ExitFailure || !strings.Contains(diag.String(), "permission denied") ||
		strings.Contains(out.String(), "database: missing") {
		t.Fatalf("status %d, stdout %q, stderr %q", code, out.String(), diag.String())
	}
}

func TestStatusReportsDatabaseStatFailure(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "loop")
	if err := os.Symlink("loop", path); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	app := App{S: &config.Settings{Database: syspath.MustAbs(path), SecretRoot: syspath.MustAbs(root)}, Out: &out, Err: &diag}
	if code := app.Run(t.Context(), CmdStatus); code != ExitFailure || !strings.Contains(diag.String(), "Unable to inspect KeePassXC database") ||
		strings.Contains(out.String(), "database: missing") {
		t.Fatalf("status %d, stdout %q, stderr %q", code, out.String(), diag.String())
	}
}

func TestStatusLabelsActiveAndInactiveUnits(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	systemctl := "#!" + sh + "\n" + `
case "$*" in
	'is-active authentik.service') printf 'active\n';;
	'is-active nas-identity-sync.timer') printf 'inactive\n'; exit 3;;
	*) exit 1;;
esac
`
	if err := os.WriteFile(filepath.Join(root, "systemctl"), []byte(systemctl), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)
	var out, diag bytes.Buffer
	app := App{
		S: &config.Settings{Database: syspath.MustAbs(filepath.Join(root, "database.kdbx")), SecretRoot: syspath.MustAbs(root)},
		R: cmdexec.NewOS(), Out: &out, Err: &diag,
	}
	if exit := app.Run(t.Context(), CmdStatus); exit != ExitOK {
		t.Fatalf("status %d: %s", exit, &diag)
	}
	for _, line := range []string{"authentik.service: active", "nas-identity-sync.timer: inactive"} {
		if !strings.Contains(out.String(), line+"\n") {
			t.Errorf("missing %q in %s", line, &out)
		}
	}
}
