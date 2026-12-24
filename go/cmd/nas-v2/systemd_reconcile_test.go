package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func systemdReconcileFixture(t *testing.T, systemctl string) reconcileArgs {
	t.Helper()
	root := t.TempDir()
	args := reconcileArgs{
		manifest: filepath.Join(root, "manifest.json"), projection: filepath.Join(root, "projection"),
		state: filepath.Join(root, "state.json"), systemd: filepath.Join(root, "runtime"),
		quadlet: filepath.Join(root, "quadlet"), systemctl: filepath.Join(root, "systemctl"),
	}
	unit := "nas-v2-demo.service"
	if err := os.Mkdir(args.projection, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(args.projection, unit)
	if err := os.WriteFile(source, []byte("[Service]\nExecStart=/bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := unitplan.Manifest{
		Lifecycle: unitplan.Lifecycle{
			SchemaVersion: 1, OwnedUnits: []string{unit}, StartUnits: []string{unit}, StopUnits: []string{},
			ReadinessUnits: []string{}, ReadinessOwners: map[string]string{}, Fingerprints: map[string]string{},
		},
		Links:        []unitplan.Link{{Target: unit, Source: source}},
		QuadletLinks: []unitplan.Link{},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args.manifest, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args.systemctl, []byte("#!/bin/sh\nset -eu\n"+systemctl), 0o700); err != nil {
		t.Fatal(err)
	}
	return args
}

func assertReconcilePathAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected %s to be absent, stat error = %v", path, err)
	}
}

func TestSystemdSnapshotRequiresStableRecognizedState(t *testing.T) {
	for _, tc := range []struct {
		code     int
		output   string
		accepted bool
	}{
		{1, "", false}, {3, "", false}, {0, "", false}, {1, "inactive", false},
		{3, "garbled", false}, {3, "activating", false}, {3, "deactivating", false},
		{0, "reloading", false}, {0, "refreshing", false}, {0, "active", true},
		{3, "inactive", true}, {3, "failed", true}, {4, "unknown", true},
	} {
		code := strconv.Itoa(tc.code)
		t.Run(code+"/"+tc.output, func(t *testing.T) {
			t.Setenv("NAS_TEST_STATUS", code)
			t.Setenv("NAS_TEST_OUTPUT", tc.output)
			log := filepath.Join(t.TempDir(), "systemctl.log")
			t.Setenv("NAS_TEST_LOG", log)
			args := systemdReconcileFixture(t, `
printf '%s\n' "$1" >> "$NAS_TEST_LOG"
if [ "$1" = is-active ]; then
    printf '%s\n' "$NAS_TEST_OUTPUT"
    exit "$NAS_TEST_STATUS"
fi
`)
			_, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
			if tc.accepted {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(args.state); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(args.state); err != nil {
					t.Fatal(err)
				}
				if _, err := reconcileSystemd(t.Context(), args, func(string, []byte) error {
					return errors.New("commit failed")
				}); err == nil || !strings.Contains(err.Error(), "commit failed") {
					t.Fatalf("failed commit returned %v", err)
				}
				calls, err := os.ReadFile(log)
				wantRestarts := 2
				if tc.output == "active" {
					wantRestarts++
				}
				if err != nil || strings.Count(string(calls), "restart\n") != wantRestarts {
					t.Fatalf("expected %d restarts, got %s (%v)", wantRestarts, calls, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "snapshot stable systemd state") {
				t.Fatalf("invalid snapshot returned %v", err)
			}
			assertReconcilePathAbsent(t, args.state)
			assertReconcilePathAbsent(t, filepath.Join(args.systemd, "nas-v2-demo.service"))
			calls, err := os.ReadFile(log)
			if err != nil || strings.ReplaceAll(string(calls), "show\n", "") != "is-active\n" {
				t.Fatalf("unexpected systemctl calls: %s (%v)", calls, err)
			}
		})
	}
}

func TestSystemdReconcileRejectsChangedSnapshotBeforeMutation(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "queried")
	t.Setenv("NAS_TEST_QUERY", marker)
	args := systemdReconcileFixture(t, `
if [ "$1" = show ]; then
    exit 0
fi
if [ "$1" != is-active ]; then
    touch "${NAS_TEST_QUERY}.mutated"
    exit 1
fi
if [ -f "$NAS_TEST_QUERY" ]; then
    echo active
else
    touch "$NAS_TEST_QUERY"
    echo inactive
    exit 3
fi
`)
	if _, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate); err == nil ||
		!strings.Contains(err.Error(), "state changed before mutation") {
		t.Fatalf("changed snapshot returned %v", err)
	}
	assertReconcilePathAbsent(t, marker+".mutated")
	assertReconcilePathAbsent(t, args.state)
	assertReconcilePathAbsent(t, filepath.Join(args.systemd, "nas-v2-demo.service"))
}

func TestSystemdReconcileRemovesFailedFirstStatePublication(t *testing.T) {
	running := filepath.Join(t.TempDir(), "running")
	t.Setenv("NAS_TEST_SYSTEMD_RUNNING", running)
	args := systemdReconcileFixture(t, `
case "$1" in
is-active)
    if [ -f "$NAS_TEST_SYSTEMD_RUNNING" ]; then
        echo active
    else
        echo inactive
        exit 3
    fi ;;
start|restart) touch "$NAS_TEST_SYSTEMD_RUNNING" ;;
stop) rm -f "$NAS_TEST_SYSTEMD_RUNNING" ;;
esac
`)
	_, err := reconcileSystemd(t.Context(), args, func(path string, raw []byte) error {
		if err := statefile.WritePrivate(path, raw); err != nil {
			return err
		}
		return errors.New("simulated state sync failure")
	})
	if err == nil || !strings.Contains(err.Error(), "simulated state sync failure") {
		t.Fatalf("failed publication returned %v", err)
	}
	assertReconcilePathAbsent(t, args.state)
	assertReconcilePathAbsent(t, running)
	assertReconcilePathAbsent(t, filepath.Join(args.systemd, "nas-v2-demo.service"))
}

func TestSystemdReconcileRestoresCommittedBytesAndActiveUnitAfterFailedStateSync(t *testing.T) {
	root := t.TempDir()
	args := reconcileArgs{
		manifest: filepath.Join(root, "manifest.json"), projection: filepath.Join(root, "current"),
		state: filepath.Join(root, "state.json"), systemd: filepath.Join(root, "runtime"),
		quadlet: filepath.Join(root, "quadlet"), systemctl: filepath.Join(root, "systemctl"),
	}
	running := filepath.Join(root, "running")
	t.Setenv("NAS_TEST_SYSTEMD_RUNNING", running)
	t.Setenv("NAS_TEST_SYSTEMD_LINKS", args.systemd)
	script := `#!/bin/sh
set -eu
case "$1" in
is-active)
    if test -f "$NAS_TEST_SYSTEMD_RUNNING"; then
        echo active
    else
        echo inactive
        exit 3
    fi ;;
restart|start) cat "$NAS_TEST_SYSTEMD_LINKS/$2" > "$NAS_TEST_SYSTEMD_RUNNING" ;;
stop) rm -f "$NAS_TEST_SYSTEMD_RUNNING" ;;
esac
`
	if err := os.WriteFile(args.systemctl, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	const unit = "nas-v2-test.service"
	makeGeneration := func(version string) string {
		t.Helper()
		projection := filepath.Join(root, "generations", version, "systemd")
		if err := os.MkdirAll(projection, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projection, unit), []byte(version), 0o600); err != nil {
			t.Fatal(err)
		}
		return projection
	}
	selectProjection := func(projection, fingerprint string) {
		t.Helper()
		if err := statefile.ReplaceLink(args.projection, projection, nascommon.FsyncDirectory); err != nil {
			t.Fatal(err)
		}
		manifest := unitplan.Manifest{
			Lifecycle: unitplan.Lifecycle{SchemaVersion: 1, OwnedUnits: []string{unit}, StartUnits: []string{unit},
				StopUnits: []string{}, ReadinessUnits: []string{}, ReadinessOwners: map[string]string{}, Fingerprints: map[string]string{unit: fingerprint}},
			Links:        []unitplan.Link{{Target: unit, Source: filepath.Join(projection, unit)}},
			QuadletLinks: []unitplan.Link{},
		}
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(args.manifest, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	original := makeGeneration("old")
	next := makeGeneration("new")
	selectProjection(original, "old")
	if _, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate); err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(args.state)
	if err != nil {
		t.Fatal(err)
	}
	previous = append(previous, ' ', '\n')
	if err := os.WriteFile(args.state, previous, 0o600); err != nil {
		t.Fatal(err)
	}
	selectProjection(next, "new")
	_, err = reconcileSystemd(t.Context(), args, func(path string, raw []byte) error {
		if err := statefile.WritePrivate(path, raw); err != nil {
			t.Fatal(err)
		}
		return errors.New("simulated post-rename sync failure")
	})
	if err == nil || !strings.Contains(err.Error(), "simulated post-rename sync failure") || strings.Contains(err.Error(), "manual recovery") {
		t.Fatalf("expected a recovered commit failure, got %v", err)
	}
	link, err := os.Readlink(filepath.Join(args.systemd, unit))
	if err != nil || link != filepath.Join(original, unit) {
		t.Fatalf("runtime link was not restored: %q, %v", link, err)
	}
	run, err := os.ReadFile(running)
	if err != nil || string(run) != "old" {
		t.Fatalf("previous unit was not restarted: %q, %v", run, err)
	}
	restored, err := os.ReadFile(args.state)
	if err != nil || !bytes.Equal(previous, restored) {
		t.Fatalf("previous state bytes were not restored: %q, %v", restored, err)
	}
}

func TestReconcileReplacesAStartingUnitThatNeverSettles(t *testing.T) {
	started := filepath.Join(t.TempDir(), "started")
	t.Setenv("NAS_TEST_SYSTEMD_RUNNING", started)
	for name, properties := range map[string]string{
		"between attempts":  "ActiveState=activating\\nSubState=auto-restart\\nNRestarts=0",
		"during an attempt": "ActiveState=activating\\nSubState=start\\nNRestarts=4",
		"running job":       "Type=oneshot\\nActiveState=activating\\nSubState=start\\nNRestarts=0",
		"first start":       "Type=notify\\nActiveState=activating\\nSubState=start\\nNRestarts=0",
	} {
		_ = os.Remove(started)
		args := systemdReconcileFixture(t, `
case "$1" in
is-active)
    if [ -f "$NAS_TEST_SYSTEMD_RUNNING" ]; then echo active; else echo activating; exit 3; fi ;;
show) printf '`+properties+`\n' ;;
start|restart) touch "$NAS_TEST_SYSTEMD_RUNNING" ;;
esac
`)
		_, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
		if refused := err != nil; refused != (name == "first start") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUnchangedReconcileQueuesStoppedExpectedUnits(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "running")
	t.Setenv("NAS_TEST_SYSTEMD_RUNNING", marker)
	args := systemdReconcileFixture(t, `
case "$1" in
is-active)
    case "$2" in
    nas-v2-demo.service)
        if [ -f "$NAS_TEST_SYSTEMD_RUNNING" ]; then echo active; exit 0; fi ;;
    nas-v2-ready-demo.service)
        if [ -f gate-failed ]; then echo failed; exit 3; fi ;;
    esac
    echo inactive
    exit 3 ;;
--no-block) echo "$*" >> "$NAS_TEST_RECONCILE_LOG" ;;
start|restart) touch "$NAS_TEST_SYSTEMD_RUNNING" ;;
stop) rm -f "$NAS_TEST_SYSTEMD_RUNNING" gate-failed ;;
reset-failed) rm -f gate-failed ;;
esac
`)
	log := filepath.Join(filepath.Dir(args.state), "recovery.log")
	t.Setenv("NAS_TEST_RECONCILE_LOG", log)
	// Prime state so the second run is an unchanged no-op.
	if _, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(marker)
	if err := os.WriteFile(filepath.Join(filepath.Dir(args.state), "gate-failed"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
	if err != nil || !result.Noop {
		t.Fatalf("no-op reconcile = %+v (%v)", result, err)
	}
	// Only the stopped expected unit is queued; no start, restart, probe or
	// reset may appear, because queueing is recovery only.
	raw, err := os.ReadFile(log)
	if err != nil || string(raw) != "--no-block start nas-v2-demo.service\n" {
		t.Fatalf("recovery log = %q (%v)", raw, err)
	}
}

func TestUnchangedReconcileNeverQueuesARunningOwnerORerun(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "running")
	t.Setenv("NAS_TEST_SYSTEMD_RUNNING", marker)
	args := systemdReconcileFixture(t, `
case "$1" in
is-active)
    if [ -f "$NAS_TEST_SYSTEMD_RUNNING" ]; then echo active; exit 0; fi
    echo inactive
    exit 3 ;;
--no-block) echo "$*" >> "$NAS_TEST_RECONCILE_LOG" ;;
start|restart) touch "$NAS_TEST_SYSTEMD_RUNNING" ;;
stop) rm -f "$NAS_TEST_SYSTEMD_RUNNING" ;;
esac
`)
	log := filepath.Join(filepath.Dir(args.state), "recovery.log")
	t.Setenv("NAS_TEST_RECONCILE_LOG", log)
	if _, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate); err != nil {
		t.Fatal(err)
	}
	result, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
	if err != nil || !result.Noop {
		t.Fatalf("no-op reconcile = %+v (%v)", result, err)
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		raw, _ := os.ReadFile(log)
		t.Fatalf("a running owner must not be queued: %s", raw)
	}
}

func TestRecoveryReportsUnqueryableUnitsWithoutFailingTheApply(t *testing.T) {
	// The apply's own snapshot observes the unit; only its later recovery
	// probe is unqueryable, so the apply still succeeds and reports it.
	started := filepath.Join(t.TempDir(), "started")
	t.Setenv("NAS_TEST_STARTED", started)
	args := systemdReconcileFixture(t, `
case "$1" in
is-active)
    if [ -f "$NAS_TEST_STARTED" ]; then exit 1; fi
    echo inactive
    exit 3 ;;
--no-block) echo "$*" >> "$NAS_TEST_RECONCILE_LOG" ;;
start|restart|try-restart) touch "$NAS_TEST_STARTED" ;;
stop) rm -f "$NAS_TEST_STARTED" ;;
esac
`)
	log := filepath.Join(filepath.Dir(args.state), "recovery.log")
	t.Setenv("NAS_TEST_RECONCILE_LOG", log)
	if _, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate); err != nil {
		t.Fatal(err)
	}
	result, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
	if err != nil || !result.Noop {
		t.Fatalf("unchanged reconcile = %+v (%v)", result, err)
	}
	want := "nas-v2-demo.service: state unavailable; not queued"
	if len(result.Recovery.Diagnostics) != 1 || result.Recovery.Diagnostics[0] != want {
		t.Fatalf("diagnostics = %q, want %q", result.Recovery.Diagnostics, want)
	}
	if len(result.Recovery.Queued) != 0 {
		t.Fatalf("an unqueryable unit must not be queued: %q", result.Recovery.Queued)
	}
}

func TestRecoveryReportsAStartThatCannotBeQueued(t *testing.T) {
	// The apply starts the unit, so only the recovery probe of the unchanged
	// second run sees an inactive unit and fails to queue it.
	started := filepath.Join(t.TempDir(), "started")
	t.Setenv("NAS_TEST_STARTED", started)
	args := systemdReconcileFixture(t, `
case "$1" in
is-active)
    if [ -f "$NAS_TEST_STARTED" ]; then echo inactive; exit 3; fi
    echo inactive
    exit 3 ;;
--no-block) echo "Unit is masked." >&2; exit 1 ;;
start|restart|try-restart) touch "$NAS_TEST_STARTED" ;;
stop) rm -f "$NAS_TEST_STARTED" ;;
esac
`)
	if _, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate); err != nil {
		t.Fatal(err)
	}
	result, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
	if err != nil || !result.Noop {
		t.Fatalf("unchanged reconcile = %+v (%v)", result, err)
	}
	if len(result.Recovery.Diagnostics) != 1 || !strings.Contains(result.Recovery.Diagnostics[0], "start could not be queued:") {
		t.Fatalf("diagnostics = %q", result.Recovery.Diagnostics)
	}
	if len(result.Recovery.Queued) != 0 {
		t.Fatalf("a start that could not be queued must not be reported as queued: %q", result.Recovery.Queued)
	}
}

func TestStoppedOwnerRerunsTheGateThatFailedForItsPreviousInstance(t *testing.T) {
	// The gate's failure describes the stopped instance: dependents Require=
	// the gate anyway, so a queued owner's gate is queued with it.
	f := newReconcileRollbackFixture(t)
	healthy := f.generation(t, "healthy", "healthy", false, true, false)
	f.selectGeneration(t, healthy)
	t.Setenv("NAS_TEST_RECONCILE_STAGE", "")
	t.Setenv("NAS_TEST_RECONCILE_FAIL_RESTORE", "")
	if _, err := reconcileSystemd(t.Context(), f.args, statefile.WritePrivate); err != nil {
		t.Fatal(err)
	}
	// The owner stopped while the gate failed for that instance.
	live := filepath.Join(f.root, "live")
	if err := os.Remove(live); err != nil {
		t.Fatal(err)
	}
	writeRollbackFixtureFile(t, filepath.Join(f.root, "gate-failed"), nil)
	log := filepath.Join(f.root, "log")
	writeRollbackFixtureFile(t, log, nil)
	result, err := reconcileSystemd(t.Context(), f.args, statefile.WritePrivate)
	if err != nil || !result.Noop {
		t.Fatalf("unchanged reconcile = %+v (%v)", result, err)
	}
	if !slices.Equal(result.Recovery.Queued, []string{rollbackOwner, rollbackGate}) {
		t.Fatalf("queued = %q, want the stopped owner with its gate", result.Recovery.Queued)
	}
	batch := rollbackOwner + " " + rollbackGate
	lines := strings.Split(string(readRollbackFixtureFile(t, log)), "\n")
	if !slices.Contains(lines, "--no-block start "+batch) {
		t.Fatalf("recovery log = %q, must queue the owner with its gate", lines)
	}
}

const (
	recoveryOwner   = "nas-v2-app.service"
	recoveryTimer   = "nas-v2-timer-app-0.timer"
	recoverySocket  = "nas-v2-activate-app.socket"
	recoveryGate    = "nas-v2-ready-app.service"
	recoveryStopped = "nas-v2-off.service"
)

// recoveryUnitsFixture projects a persistent owner with its readiness gate, a
// job timer, an activation socket and an explicitly stopped unit, so recovery's
// candidates, gate pairing and exclusions are observable together.
func recoveryUnitsFixture(t *testing.T, systemctl string) (reconcileArgs, unitplan.Manifest) {
	t.Helper()
	root := t.TempDir()
	args := reconcileArgs{
		manifest: filepath.Join(root, "manifest.json"), projection: filepath.Join(root, "projection"),
		state: filepath.Join(root, "state.json"), systemd: filepath.Join(root, "runtime"),
		quadlet: filepath.Join(root, "quadlet"), systemctl: filepath.Join(root, "systemctl"),
	}
	if err := os.Mkdir(args.projection, 0o700); err != nil {
		t.Fatal(err)
	}
	owned := []string{recoveryOwner, recoveryTimer, recoverySocket, recoveryGate, recoveryStopped}
	links := make([]unitplan.Link, 0, len(owned))
	fingerprints := map[string]string{}
	for _, unit := range owned {
		source := filepath.Join(args.projection, unit)
		body := "[Unit]\nDescription=fixture\n[Service]\nExecStart=/bin/true\n"
		if unit == recoveryGate {
			body = fmt.Sprintf("[Unit]\nDescription=fixture\nRequires=%s\nAfter=%s\n[Service]\nExecStart=/bin/true\n",
				recoveryOwner, recoveryOwner)
		}
		if err := os.WriteFile(source, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		links = append(links, unitplan.Link{Target: unit, Source: source})
		fingerprints[unit] = "v1"
	}
	manifest := unitplan.Manifest{
		Lifecycle: unitplan.Lifecycle{
			SchemaVersion: 1, OwnedUnits: owned,
			StartUnits: []string{recoveryOwner, recoveryTimer, recoverySocket, recoveryGate},
			StopUnits:  []string{recoveryStopped}, ReadinessUnits: []string{recoveryGate},
			ReadinessOwners: map[string]string{recoveryGate: recoveryOwner}, Fingerprints: fingerprints,
		},
		Links: links, QuadletLinks: []unitplan.Link{},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args.manifest, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args.systemctl, []byte("#!/bin/sh\nset -eu\n"+systemctl), 0o700); err != nil {
		t.Fatal(err)
	}
	return args, manifest
}

func TestRecoveryNeverExceedsItsTimeBudget(t *testing.T) {
	// An exhausted budget reports the unprobed units; it neither queues them
	// nor lets the apply fail on a slow manager.
	log := filepath.Join(t.TempDir(), "systemctl.log")
	t.Setenv("NAS_TEST_LOG", log)
	args := systemdReconcileFixture(t, `
printf '%s\n' "$*" >> "$NAS_TEST_LOG"
if [ "$1" = is-active ]; then printf 'inactive\n'; exit 3; fi
`)
	recovery := queueExpectedUnits(t.Context(), nativetool.Systemctl(args.systemctl),
		[]string{"nas-v2-demo.service"}, nil, nil, 0)
	if !slices.Equal(recovery.Diagnostics,
		[]string{"nas-v2-demo.service: recovery time budget exhausted; not queued"}) {
		t.Fatalf("diagnostics = %q", recovery.Diagnostics)
	}
	if len(recovery.Queued) != 0 {
		t.Fatalf("an exhausted budget queued %q", recovery.Queued)
	}
	if _, err := os.Stat(log); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an exhausted budget still probed: %v", err)
	}
}

func TestRecoveryReportsFailedTransitionalAndUnqueryableUnits(t *testing.T) {
	unhealthy := filepath.Join(t.TempDir(), "unhealthy")
	t.Setenv("NAS_TEST_UNHEALTHY", unhealthy)
	args, _ := recoveryUnitsFixture(t, `
printf '%s\n' "$*" >> "$NAS_TEST_RECONCILE_LOG"
case "$1" in
is-active)
    if [ -f "$NAS_TEST_UNHEALTHY" ]; then
        case "$2" in
        nas-v2-app.service) printf 'failed\n'; exit 3 ;;
        nas-v2-timer-app-0.timer) printf 'activating\n'; exit 3 ;;
        nas-v2-activate-app.socket) exit 1 ;;
        esac
    fi
    printf 'inactive\n'
    exit 3 ;;
esac
`)
	log := filepath.Join(filepath.Dir(args.state), "recovery.log")
	t.Setenv("NAS_TEST_RECONCILE_LOG", log)
	if _, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unhealthy, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
	if err != nil || !result.Noop {
		t.Fatalf("unchanged reconcile = %+v (%v)", result, err)
	}
	// Failed, transitional and unqueryable units keep their diagnostic state;
	// only cleanly inactive units are queued.
	want := []string{
		"nas-v2-activate-app.socket: state unavailable; not queued",
		"nas-v2-app.service: failed; not queued",
		"nas-v2-timer-app-0.timer: activating; not queued",
	}
	if !slices.Equal(result.Recovery.Diagnostics, want) {
		t.Fatalf("diagnostics = %q, want %q", result.Recovery.Diagnostics, want)
	}
	if len(result.Recovery.Queued) != 0 {
		t.Fatalf("an unhealthy unit was queued: %q", result.Recovery.Queued)
	}
	if raw, err := os.ReadFile(log); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "--no-block") || strings.HasPrefix(line, "start ") {
				t.Fatalf("recovery started an unhealthy unit: %s", raw)
			}
		}
	}
}

func TestRecoverySkipsUnitsTheApplyHandled(t *testing.T) {
	args, _ := recoveryUnitsFixture(t, `
case "$1" in
is-active) printf 'inactive\n'; exit 3 ;;
esac
`)
	result, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
	if err != nil {
		t.Fatal(err)
	}
	if result.Noop {
		t.Fatal("a first apply is not a no-op")
	}
	// The apply started or restarted every expected unit itself; recovery must
	// not queue them a second time.
	if len(result.Recovery.Queued) != 0 || len(result.Recovery.Diagnostics) != 0 {
		t.Fatalf("recovery = %+v", result.Recovery)
	}
}

func TestRecoveryNeverStartsAUnitTheApplyStopped(t *testing.T) {
	recovered := filepath.Join(t.TempDir(), "recovered")
	t.Setenv("NAS_TEST_RECOVERED", recovered)
	args, manifest := recoveryUnitsFixture(t, `
printf '%s\n' "$*" >> "$NAS_TEST_RECONCILE_LOG"
case "$1" in
is-active)
    if [ -f "$NAS_TEST_RECOVERED" ]; then
        case "$2" in
        nas-v2-timer-app-0.timer|nas-v2-activate-app.socket) printf 'active\n'; exit 0 ;;
        esac
    fi
    printf 'inactive\n'
    exit 3 ;;
esac
`)
	log := filepath.Join(filepath.Dir(args.state), "recovery.log")
	t.Setenv("NAS_TEST_RECONCILE_LOG", log)
	if _, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate); err != nil {
		t.Fatal(err)
	}
	// A reviewed change moves the persistent owner and its gate to stopUnits.
	manifest.StartUnits = []string{recoveryTimer, recoverySocket}
	manifest.StopUnits = []string{recoveryStopped, recoveryOwner, recoveryGate}
	manifest.ReadinessUnits = []string{}
	manifest.ReadinessOwners = map[string]string{}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(args.manifest, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recovered, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
	if err != nil {
		t.Fatal(err)
	}
	if result.Noop {
		t.Fatal("stopping an expected unit is not a no-op")
	}
	if !slices.Contains(result.Stopped, recoveryOwner) {
		t.Fatalf("stopped = %q", result.Stopped)
	}
	if len(result.Recovery.Queued) != 0 {
		t.Fatalf("recovery restarted a unit the apply stopped: %q", result.Recovery.Queued)
	}
}

// One application that cannot start must not take the others down at boot, when
// there is no earlier state to return to. Later it still rolls back its change.
func TestOnlyALaterApplyRollsBackAUnitThatCannotStart(t *testing.T) {
	args := systemdReconcileFixture(t, `
case "$1" in
is-active) echo inactive; exit 3 ;;
start|restart) echo "image not found" >&2; exit 1 ;;
esac
`)
	result, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate)
	if err != nil || len(result.Failed) != 1 || !strings.Contains(result.Failed[0], "image not found") {
		t.Fatalf("first apply = %+v (%v), want one recorded failure", result, err)
	}
	if _, err := os.Stat(args.state); err != nil {
		t.Fatalf("the first apply did not record its state: %v", err)
	}

	source := filepath.Join(args.projection, "nas-v2-demo.service")
	if err := os.WriteFile(source, []byte("[Service]\nExecStart=/bin/false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcileSystemd(t.Context(), args, statefile.WritePrivate); err == nil || !strings.Contains(err.Error(), "image not found") {
		t.Fatalf("later apply error = %v, want the failed start", err)
	}
}
