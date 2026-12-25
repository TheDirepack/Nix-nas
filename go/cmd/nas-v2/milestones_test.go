package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/apply"
	"github.com/TheDirepack/Nix-nas/go/internal/control"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/generation"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

// observedAppliance is the reference appliance after one complete apply.
type observedAppliance struct {
	control control.Control
	state   unitplan.Lifecycle
	units   map[string]map[string]string
	path    string
	// rebooted means that no apply ran since the boot.
	rebooted bool
}

func applied(t *testing.T) *observedAppliance {
	t.Helper()
	options, installed := referenceAppliance(t)
	options.Spec = filepath.Join(filepath.Dir(options.Systemd.AppRoot), "services.yaml")
	files, err := apply.Files(t.Context(), options, installed)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := desiredstate.Read(options.Spec)
	if err != nil {
		t.Fatal(err)
	}
	effective, _, err := apply.Compile(snapshot, options.Options, options.Tolerate(&unitplan.State{}))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	run := t.TempDir()
	appliance := &observedAppliance{units: map[string]map[string]string{}, path: filepath.Join(run, "units")}
	for _, file := range files {
		if filepath.Base(file.Path) == "manifest.json" {
			if err := json.Unmarshal(file.Data, &appliance.state); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Mkdir(filepath.Join(run, generation.AppliedLink), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"effective.json", generation.AppliedLink + "/effective.json"} {
		if err := os.WriteFile(filepath.Join(run, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	systemctl := filepath.Join(run, "systemctl")
	if err := os.WriteFile(systemctl, []byte("#!/bin/sh\ncat "+appliance.path+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	appliance.control = control.Control{Options: options.Options, Effective: filepath.Join(run, "effective.json"),
		Reconciled: filepath.Join(run, generation.AppliedState), Systemctl: systemctl}
	for _, unit := range appliance.state.OwnedUnits {
		appliance.units[unit] = map[string]string{"LoadState": "loaded", "ActiveState": "inactive", "Result": "success",
			"ConditionResult": "no", "AssertResult": "no"}
	}
	for _, unit := range appliance.state.StartUnits {
		appliance.units[unit]["ActiveState"] = "active"
		appliance.units[unit]["ActiveEnterTimestampMonotonic"] = "100"
	}
	for gate := range appliance.state.ReadinessOwners {
		appliance.units[gate] = map[string]string{"LoadState": "loaded", "ActiveState": "inactive", "Result": "success", "ExecMainStartTimestampMonotonic": "120"}
	}
	return appliance
}

// again returns the same appliance, so that a case can change its units.
func (appliance *observedAppliance) again() *observedAppliance {
	next := *appliance
	next.units = map[string]map[string]string{}
	for unit, properties := range appliance.units {
		next.units[unit] = maps.Clone(properties)
	}
	return &next
}

func (appliance *observedAppliance) row(t *testing.T, id string) map[string]any {
	t.Helper()
	raw, err := json.Marshal(appliance.state)
	if err != nil {
		t.Fatal(err)
	}
	if appliance.rebooted {
		appliance.control.Reconciled += ".absent"
	} else if err := os.WriteFile(appliance.control.Reconciled, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	for _, unit := range slices.Sorted(maps.Keys(appliance.units)) {
		fmt.Fprintf(&output, "Id=%s\n", unit)
		for key, value := range appliance.units[unit] {
			fmt.Fprintf(&output, "%s=%s\n", key, value)
		}
		output.WriteString("\n")
	}
	if err := os.WriteFile(appliance.path, []byte(output.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := appliance.control.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range result["services"].([]editor.Object) {
		if row["id"] == id {
			return row
		}
	}
	t.Fatalf("no row for %s", id)
	return nil
}

func TestEveryExpectedUnitBelongsToAnApplication(t *testing.T) {
	appliance := applied(t)
	shown := map[string]bool{}
	result := appliance.row(t, "office")
	for _, id := range []string{"console", "photos", "database", "migrate", "nightly", "reports", "media", "sensor", "camera", "office", "desk"} {
		row := appliance.row(t, id)
		if row["verified"] != true {
			t.Errorf("%s has no verified row", id)
		}
		for _, unit := range row["units"].([]editor.Object) {
			shown[unit["unit"].(string)] = true
		}
	}
	for _, unit := range appliance.state.StartUnits {
		if !shown[unit] && !strings.HasPrefix(unit, "nas-v2-source-") {
			t.Errorf("the status hides %s", unit)
		}
	}
	if result["milestones"].(editor.Object)["converged"] != "yes" {
		t.Errorf("a sleeping application is reported as not converged: %v", result)
	}
}

func TestMilestonesTellApartHowFarAnApplicationGot(t *testing.T) {
	unit := func(name string, properties ...string) func(*observedAppliance) {
		return func(appliance *observedAppliance) {
			for _, property := range properties {
				key, value, _ := strings.Cut(property, "=")
				appliance.units[name][key] = value
			}
		}
	}
	complete := applied(t)
	for _, test := range []struct {
		name, id                              string
		change                                func(*observedAppliance)
		published, applied, converged, health string
		problem                               string
	}{
		{"ready daemon", "database", nil, "yes", "yes", "yes", "yes", ""},
		{"daemon without a check", "camera", nil, "yes", "yes", "yes", "unknown", ""},
		{"check of an earlier instance", "database", unit("nas-v2-ready-database.service", "ExecMainStartTimestampMonotonic=90"),
			"yes", "yes", "yes", "unknown", ""},
		{"failed check", "database", unit("nas-v2-ready-database.service", "ActiveState=failed", "Result=exit-code"),
			"yes", "yes", "no", "no", "nas-v2-ready-database.service failed (exit-code)"},
		{"exhausted start attempts", "camera", unit("nas-v2-camera.service", "ActiveState=failed", "Result=start-limit-hit"),
			"yes", "yes", "no", "no", "used up its start attempts"},
		{"restart loop", "camera", unit("nas-v2-camera.service", "ActiveState=activating", "SubState=auto-restart", "NRestarts=4"),
			"yes", "yes", "no", "no", "restarts (4 so far)"},
		{"skipped required unit", "camera", unit("nas-v2-camera.service", "ActiveState=inactive", "ConditionTimestampMonotonic=5"),
			"yes", "yes", "no", "unknown", "skipped because a start condition is not met"},
		{"never started", "camera", unit("nas-v2-camera.service", "ActiveState=inactive"),
			"yes", "yes", "no", "unknown", "nas-v2-camera.service is stopped"},
		{"dead activation socket", "office", unit("nas-v2-activate-office-main.socket", "ActiveState=failed", "Result=resources"),
			"yes", "yes", "no", "no", "office-main.socket failed"},
		{"failed on-demand owner", "office", unit("nas-v2-office.service", "ActiveState=failed", "Result=exit-code"),
			"yes", "yes", "yes", "no", "nas-v2-office.service failed"},
		{"job that never ran", "nightly", nil, "yes", "yes", "yes", "unknown", ""},
		{"job that ran", "nightly", unit("nas-v2-nightly.service", "ExecMainStartTimestampMonotonic=7"), "yes", "yes", "yes", "yes", ""},
		{"failed job", "nightly", unit("nas-v2-nightly.service", "ActiveState=failed", "Result=timeout"),
			"yes", "yes", "yes", "no", "nas-v2-nightly.service failed (timeout)"},
		{"stopped schedule", "nightly", unit("nas-v2-timer-nightly-0.timer", "ActiveState=inactive"),
			"yes", "yes", "no", "unknown", "nas-v2-timer-nightly-0.timer is stopped"},
		{"finished container", "media", unit("nas-v2-media-migrate.service", "ActiveState=inactive", "ExecMainStartTimestampMonotonic=7"),
			"yes", "yes", "yes", "unknown", `The credential "api-key" is locked; unlock the NAS`},
		{"dead container", "media", unit("nas-v2-media-server.service", "ActiveState=failed", "Result=exit-code"),
			"yes", "yes", "no", "no", "nas-v2-media-server.service failed"},
		{"left out", "camera", func(appliance *observedAppliance) {
			appliance.state.Skipped = map[string]string{"camera": "no such device"}
		}, "yes", "no", "no", "unknown", "Left out: no such device"},
		{"apply stopped halfway", "camera", func(appliance *observedAppliance) {
			raw, err := os.ReadFile(appliance.control.Effective)
			if err != nil {
				t.Fatal(err)
			}
			appliance.control.Effective = filepath.Join(t.TempDir(), "effective.json")
			if err := os.WriteFile(appliance.control.Effective, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "yes", "no", "no", "unknown", "not applied completely"},
		// /run is empty after a reboot; only the desired state survives it.
		{"after a reboot", "camera", func(appliance *observedAppliance) {
			appliance.control.Effective = filepath.Join(t.TempDir(), "effective.json")
			appliance.rebooted = true
		}, "no", "no", "no", "unknown", "not published"},
		{"unit that systemd did not report", "camera", func(appliance *observedAppliance) {
			delete(appliance.units, "nas-v2-camera.service")
		}, "yes", "yes", "unknown", "unknown", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			appliance := complete.again()
			if test.change != nil {
				test.change(appliance)
			}
			row := appliance.row(t, test.id)
			want := editor.Object{"published": test.published, "applied": test.applied, "converged": test.converged, "healthy": test.health}
			problems := strings.Join(row["problems"].([]string), "\n")
			if got := row["milestones"].(editor.Object); !maps.Equal(got, want) {
				t.Errorf("milestones %v, want %v (%s)", got, want, problems)
			}
			if test.problem == "" && problems != "" || !strings.Contains(problems, test.problem) {
				t.Errorf("problems %q, want %q", problems, test.problem)
			}
		})
	}
}
