package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

const (
	rollbackOwner     = "nas-v2-demo.service"
	rollbackGate      = "nas-v2-ready-demo.service"
	rollbackTrigger   = "nas-v2-trigger.service"
	rollbackContainer = "nas-v2-demo.container"
)

type reconcileRollbackFixture struct {
	args reconcileArgs
	root string
}

func newReconcileRollbackFixture(t *testing.T) reconcileRollbackFixture {
	t.Helper()
	root := t.TempDir()
	t.Setenv("NAS_TEST_RECONCILE", root)
	fixture := reconcileRollbackFixture{
		root: root,
		args: reconcileArgs{
			projection: filepath.Join(root, "current"), state: filepath.Join(root, "state.json"),
			systemd: filepath.Join(root, "systemd"), quadlet: filepath.Join(root, "quadlet"),
			systemctl: filepath.Join(root, "systemctl"),
		},
	}
	body := `#!/bin/sh
set -eu
cd "$NAS_TEST_RECONCILE"
printf '%s\n' "$*" >> log
owner=nas-v2-demo.service
gate=nas-v2-ready-demo.service
trigger=nas-v2-trigger.service
phase=${NAS_TEST_RECONCILE_STAGE:-}
unit=${2:-}
case "$1" in
is-active)
    case "$unit" in
    "$owner")
        if [ "$phase" = query ] && [ -f gate-failed ]; then exit 1; fi
        if [ -f owner-starting ]; then echo activating; exit 3; fi
        if [ -f live ]; then echo active; exit 0; fi ;;
    "$gate")
        if [ -f gate-failed ]; then echo failed; exit 3; fi ;;
    "$trigger")
        if [ -f trigger-running ]; then echo active; exit 0; fi ;;
    esac
    echo inactive
    exit 3 ;;
start|restart|try-restart)
    case "$unit" in
    "$owner")
        desired=$(sed -n 's/^Image=//p' quadlet/nas-v2-demo.container)
        if [ "$desired" = healthy ] && [ "${NAS_TEST_RECONCILE_FAIL_RESTORE:-}" = yes ]; then exit 1; fi
        printf '%s' "$desired" > live
        if [ "$desired" = candidate ] && [ "$phase" = restart ]; then exit 1; fi ;;
    "$trigger")
        touch trigger-running
        printf healthy > live
        case "$phase" in
        dependency-starting-error) touch owner-starting; exit 1 ;;
        dependency-start-error|dependency-ungated-error) exit 1 ;;
        esac ;;
    "$gate")
        case "$phase" in
        probe-only|dependency|retry-probe) printf healthy > live ;;
        esac
        case "$phase" in
        readiness|readiness-existing-failure|probe-only|dependency|query|reset)
            touch gate-failed
            exit 1 ;;
        esac ;;
    esac ;;
stop)
    case "$unit" in
    "$owner")
        if [ "${NAS_TEST_RECONCILE_FAIL_RESTORE:-}" = yes ]; then exit 1; fi
        rm -f live owner-starting ;;
    "$trigger") rm -f trigger-running ;;
    esac ;;
reset-failed)
    if [ "$unit" = "$gate" ]; then
        if [ "$phase" = reset ]; then exit 1; fi
        rm -f gate-failed
    fi ;;
esac
`
	if err := os.WriteFile(fixture.args.systemctl, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func writeRollbackFixtureFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readRollbackFixtureFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (f reconcileRollbackFixture) generation(t *testing.T, name, image string, dependency, gated, changedProbe bool) string {
	t.Helper()
	projection := filepath.Join(f.root, "generations", name, "systemd")
	if err := os.MkdirAll(projection, 0o700); err != nil {
		t.Fatal(err)
	}
	container := filepath.Join(projection, rollbackContainer)
	writeRollbackFixtureFile(t, container, fmt.Appendf(nil, "[Container]\nImage=%s\n", image))
	budget := 900
	manifest := unitplan.Manifest{
		Lifecycle: unitplan.Lifecycle{
			SchemaVersion: 1, ActivationTimeoutSeconds: &budget,
			OwnedUnits: []string{rollbackOwner}, StartUnits: []string{rollbackOwner}, StopUnits: []string{},
			ReadinessUnits: []string{}, ReadinessOwners: map[string]string{}, Fingerprints: map[string]string{rollbackOwner: image},
		},
		Links: []unitplan.Link{}, QuadletLinks: []unitplan.Link{{Source: container, Target: rollbackContainer}},
	}
	if gated {
		gate := filepath.Join(projection, rollbackGate)
		writeRollbackFixtureFile(t, gate, fmt.Appendf(nil, "[Unit]\nRequires=%s\nAfter=%s\n[Service]\nExecStart=/bin/true\n", rollbackOwner, rollbackOwner))
		manifest.Links = append(manifest.Links, unitplan.Link{Source: gate, Target: rollbackGate})
		manifest.OwnedUnits = append(manifest.OwnedUnits, rollbackGate)
		manifest.StartUnits = append(manifest.StartUnits, rollbackGate)
		manifest.ReadinessUnits = append(manifest.ReadinessUnits, rollbackGate)
		manifest.ReadinessOwners[rollbackGate] = rollbackOwner
		manifest.Fingerprints[rollbackGate] = "stable-gate"
		if changedProbe {
			manifest.Fingerprints[rollbackGate] = "changed-gate"
		}
	}
	if dependency {
		trigger := filepath.Join(projection, rollbackTrigger)
		writeRollbackFixtureFile(t, trigger, fmt.Appendf(nil, "[Unit]\nRequires=%s\n[Service]\nExecStart=/bin/true\n", rollbackOwner))
		manifest.Links = append(manifest.Links, unitplan.Link{Source: trigger, Target: rollbackTrigger})
		manifest.OwnedUnits = append(manifest.OwnedUnits, rollbackTrigger)
		manifest.StartUnits = append(manifest.StartUnits, rollbackTrigger)
		manifest.Fingerprints[rollbackTrigger] = "new-trigger"
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	writeRollbackFixtureFile(t, filepath.Join(projection, "manifest.json"), raw)
	return projection
}

func (f *reconcileRollbackFixture) selectGeneration(t *testing.T, projection string) {
	t.Helper()
	if err := statefile.ReplaceLink(f.args.projection, projection, nascommon.FsyncDirectory); err != nil {
		t.Fatal(err)
	}
	f.args.manifest = filepath.Join(projection, "manifest.json")
}

func TestSystemdReconcileRollsBackFailedCandidate(t *testing.T) {
	for _, stage := range []string{
		"restart", "readiness", "probe-only", "dependency", "dependency-start-error", "dependency-starting-error",
		"dependency-ungated-error", "readiness-existing-failure", "query", "reset",
		"commit", "commit-existing-failure", "publish", "state-restore-blocked",
	} {
		dependency := strings.HasPrefix(stage, "dependency")
		probeOnly := stage == "probe-only" || dependency
		for _, initiallyActive := range []bool{false, true} {
			for _, failRestore := range []bool{false, true} {
				if probeOnly && (initiallyActive || failRestore) {
					continue
				}
				t.Run(fmt.Sprintf("%s/active=%t/restore-fails=%t", stage, initiallyActive, failRestore), func(t *testing.T) {
					f := newReconcileRollbackFixture(t)
					gated := stage != "dependency-ungated-error"
					healthy := f.generation(t, "healthy", "healthy", false, gated, false)
					image := "candidate"
					if probeOnly {
						image = "healthy"
					}
					candidate := f.generation(t, "candidate", image, dependency, gated, stage == "probe-only")
					f.selectGeneration(t, healthy)
					t.Setenv("NAS_TEST_RECONCILE_STAGE", "")
					t.Setenv("NAS_TEST_RECONCILE_FAIL_RESTORE", "")
					if _, err := reconcileSystemd(t.Context(), f.args, statefile.WritePrivate); err != nil {
						t.Fatal(err)
					}
					previous := append(readRollbackFixtureFile(t, f.args.state), ' ', '\n')
					writeRollbackFixtureFile(t, f.args.state, previous)
					live := filepath.Join(f.root, "live")
					if !initiallyActive {
						if err := os.Remove(live); err != nil {
							t.Fatal(err)
						}
					}
					priorGateFailure := strings.HasSuffix(stage, "existing-failure")
					gateFailure := filepath.Join(f.root, "gate-failed")
					if priorGateFailure {
						writeRollbackFixtureFile(t, gateFailure, nil)
					}
					f.selectGeneration(t, candidate)
					plan, err := planSystemdReconcile(f.args)
					if err != nil || plan.timeout != 900*time.Second {
						t.Fatalf("candidate reconcile timeout = %v (%v)", plan.timeout, err)
					}
					t.Setenv("NAS_TEST_RECONCILE_STAGE", stage)
					if failRestore {
						t.Setenv("NAS_TEST_RECONCILE_FAIL_RESTORE", "yes")
					}
					commit := func(path string, raw []byte) error {
						if strings.HasPrefix(stage, "commit") {
							return errors.New("simulated commit failure")
						}
						if stage == "state-restore-blocked" {
							preserved := path + ".preserved"
							if err := os.Rename(path, preserved); err != nil {
								t.Fatal(err)
							}
							if err := os.Symlink(preserved, path); err != nil {
								t.Fatal(err)
							}
							return errors.New("simulated state publication failure")
						}
						if err := statefile.WritePrivate(path, raw); err != nil {
							return err
						}
						if stage == "publish" {
							return errors.New("simulated post-publication sync failure")
						}
						return nil
					}
					_, err = reconcileSystemd(t.Context(), f.args, commit)
					if err == nil {
						t.Fatal("candidate unexpectedly reconciled")
					}
					wantManualRecovery := failRestore || stage == "query" || stage == "reset" || stage == "state-restore-blocked"
					if strings.Contains(err.Error(), "manual recovery required") != wantManualRecovery {
						t.Errorf("manual recovery = %t, reconcile error = %v", wantManualRecovery, err)
					}
					diagnostic := rollbackGate
					switch stage {
					case "restart":
						diagnostic = "restart " + rollbackOwner
					case "dependency-start-error", "dependency-starting-error", "dependency-ungated-error":
						diagnostic = rollbackTrigger
					case "commit", "commit-existing-failure":
						diagnostic = "simulated commit failure"
					case "publish":
						diagnostic = "simulated post-publication sync failure"
					case "state-restore-blocked":
						diagnostic = "unable to restore reconcile state"
					}
					if !strings.Contains(err.Error(), diagnostic) {
						t.Errorf("expected %q in reconcile error: %v", diagnostic, err)
					}
					if priorGateFailure && !strings.Contains(err.Error(), "readiness units already failed before apply: "+rollbackGate) {
						t.Errorf("prior readiness failure omitted: %v", err)
					}
					if got := readRollbackFixtureFile(t, f.args.state); !bytes.Equal(got, previous) {
						t.Errorf("pre-apply state was changed: %s", got)
					}
					target := filepath.Join(f.args.quadlet, rollbackContainer)
					if restored, err := os.Readlink(target); err != nil || restored != filepath.Join(healthy, rollbackContainer) {
						t.Errorf("restored container link = %q (%v)", restored, err)
					}
					for generation, expected := range map[string]string{healthy: "healthy", candidate: image} {
						if got := readRollbackFixtureFile(t, filepath.Join(generation, rollbackContainer)); string(got) != "[Container]\nImage="+expected+"\n" {
							t.Errorf("generation %s changed: %s", generation, got)
						}
						assertReconcilePathAbsent(t, filepath.Join(generation, ".activated"))
					}
					if wantManualRecovery {
						return
					}
					if initiallyActive {
						if got := readRollbackFixtureFile(t, live); string(got) != "healthy" {
							t.Errorf("live owner = %s, want healthy", got)
						}
					} else {
						assertReconcilePathAbsent(t, live)
					}
					if !priorGateFailure {
						assertReconcilePathAbsent(t, gateFailure)
					} else if _, err := os.Stat(gateFailure); err != nil {
						t.Errorf("preexisting gate failure lost: %v", err)
					}
					log := filepath.Join(f.root, "log")
					writeRollbackFixtureFile(t, log, nil)
					f.selectGeneration(t, healthy)
					result, err := reconcileSystemd(t.Context(), f.args, statefile.WritePrivate)
					if err != nil || !result.Noop {
						t.Fatalf("previous generation reconcile = %+v (%v)", result, err)
					}
					// Recovery observes every expected unit, so an active owner is only probed and
					// an inactive one is queued; no verb that mutates may appear.
					for _, verb := range []string{"restart", "stop", "reset-failed", "try-restart", "daemon-reload"} {
						if strings.Contains(string(readRollbackFixtureFile(t, log)), verb) {
							t.Fatalf("no-op reconcile ran %q: %s", verb, readRollbackFixtureFile(t, log))
						}
					}
					if !strings.Contains(string(readRollbackFixtureFile(t, log)), "is-active "+rollbackOwner) {
						t.Fatalf("no-op reconcile must observe the expected unit: %s", readRollbackFixtureFile(t, log))
					}
					if initiallyActive && strings.Contains(string(readRollbackFixtureFile(t, log)), "--no-block start") {
						t.Fatalf("no-op reconcile queued an active unit: %s", readRollbackFixtureFile(t, log))
					}
					if !initiallyActive && !strings.Contains(string(readRollbackFixtureFile(t, log)), "--no-block start") {
						t.Fatalf("no-op reconcile must queue the stopped expected unit: %s", readRollbackFixtureFile(t, log))
					}
					t.Setenv("NAS_TEST_RECONCILE_STAGE", "")
					if stage == "probe-only" {
						t.Setenv("NAS_TEST_RECONCILE_STAGE", "retry-probe")
					}
					f.selectGeneration(t, candidate)
					if _, err := reconcileSystemd(t.Context(), f.args, statefile.WritePrivate); err != nil {
						t.Fatalf("retry of candidate failed: %v", err)
					}
					if got := readRollbackFixtureFile(t, live); string(got) != image {
						t.Errorf("candidate retry left live version %s, want %s", got, image)
					}
				})
			}
		}
	}
}
