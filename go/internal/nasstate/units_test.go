package nasstate

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

type unitCall struct{ action, unit string }

func (f *fixture) unitCalls() []unitCall {
	var calls []unitCall
	for _, call := range f.systemctlCalls() {
		fields := strings.Fields(call)
		if len(fields) >= 2 {
			calls = append(calls, unitCall{fields[0], fields[len(fields)-1]})
		}
	}
	return calls
}

func result(code int) nascommon.CommandResult { return nascommon.CommandResult{ReturnCode: code} }

func TestQuiesceFailureRestartsUnitsAlreadyStopped(t *testing.T) {
	f := newFixture(t, "")
	f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
		if strings.Join(argv, " ") == "systemctl stop one.service" {
			return result(1), true, nil
		}
		return nascommon.CommandResult{}, false, nil
	}
	err := f.m.stopActiveUnits(UnitSnapshot{{"one.service", true}, {"two.service", true}})
	mustFail(t, err, "systemctl operation failed: stop one.service")
	want := []string{"stop two.service", "stop one.service", "start one.service", "start two.service"}
	if got := f.systemctlCalls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestQuiesceFailureRestoresTheUnitWhoseStopPartiallySucceeded(t *testing.T) {
	f := newFixture(t, "")
	snapshot := UnitSnapshot{{"unattempted.service", true}, {"one.service", true}, {"two.service", true}, {"inactive.service", false}}
	active := map[string]bool{}
	for _, item := range snapshot {
		active[item.Unit] = item.Active
	}
	original := errors.New("stop acknowledgement failed")
	f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
		active[argv[len(argv)-1]] = argv[1] == "start"
		if strings.Join(argv, " ") == "systemctl stop one.service" {
			return nascommon.CommandResult{}, true, original
		}
		return nascommon.CommandResult{}, true, nil
	}
	err := f.m.stopActiveUnits(snapshot)
	if !errors.Is(err, original) {
		t.Fatalf("error = %v", err)
	}
	for _, item := range snapshot {
		if active[item.Unit] != item.Active {
			t.Errorf("%s active = %v, want %v", item.Unit, active[item.Unit], item.Active)
		}
	}
	want := []string{"stop two.service", "stop one.service", "start one.service", "start two.service"}
	if got := f.systemctlCalls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestQuiesceRecoveryAttemptsEveryAffectedUnitAndRetainsBothFailures(t *testing.T) {
	f := newFixture(t, "")
	f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
		switch {
		case argv[1] == "start":
			return result(1), true, nil
		case argv[len(argv)-1] == "one.service":
			return result(1), true, nil
		}
		return nascommon.CommandResult{}, false, nil
	}
	err := f.m.stopActiveUnits(UnitSnapshot{{"one.service", true}, {"two.service", true}})
	mustFail(t, err, "start one.service", "start two.service")
	var state *StateError
	if !errors.As(err, &state) || state.Cause == nil || !strings.Contains(state.Cause.Error(), "stop one.service") {
		t.Fatalf("original failure not retained: %#v", err)
	}
	calls := f.systemctlCalls()
	if !reflect.DeepEqual(calls[len(calls)-2:], []string{"start one.service", "start two.service"}) {
		t.Fatalf("calls = %v", calls)
	}
}

func TestUnitRecoveryAggregatesFailuresAndRecoversLaterUnits(t *testing.T) {
	f := newFixture(t, "")
	snapshot := UnitSnapshot{
		{"start-one.service", true}, {"stop-one.service", false}, {"start-two.service", true}, {"stop-two.service", false},
		{"later-start.service", true}, {"later-stop.service", false}, {"already-active.service", true}, {"already-inactive.service", false},
	}
	active := map[string]bool{}
	for _, item := range snapshot {
		active[item.Unit] = !item.Active
	}
	active["already-active.service"], active["already-inactive.service"] = true, false
	failures := map[string]bool{}
	for _, item := range snapshot[:4] {
		failures[item.Unit] = true
	}
	f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
		unit := argv[len(argv)-1]
		if argv[1] == "is-active" {
			if active[unit] {
				return result(0), true, nil
			}
			return result(3), true, nil
		}
		if failures[unit] {
			return result(1), true, nil
		}
		active[unit] = argv[1] == "start"
		return result(0), true, nil
	}
	err := f.m.restoreUnitState(snapshot)
	for unit := range failures {
		action := "stop"
		if snapshot.get(unit) {
			action = "start"
		}
		mustFail(t, err, action+" "+unit)
	}
	if !active["later-start.service"] || active["later-stop.service"] {
		t.Fatal("later units were not recovered")
	}
	for _, call := range f.unitCalls() {
		if (call.action == "start" && call.unit == "already-active.service") || (call.action == "stop" && call.unit == "already-inactive.service") {
			t.Fatalf("unnecessary %v", call)
		}
	}
	for unit := range failures {
		delete(failures, unit)
	}
	mustNotFail(t, f.m.restoreUnitState(snapshot))
	for _, item := range snapshot {
		if active[item.Unit] != item.Active {
			t.Errorf("%s active = %v", item.Unit, active[item.Unit])
		}
	}
}

func TestUnitRecoveryReportsObservationAndActionFailuresInSnapshotOrder(t *testing.T) {
	f := newFixture(t, "")
	snapshot := UnitSnapshot{
		{"observe-active.service", true}, {"start.service", true}, {"observe-inactive.service", false}, {"stop.service", false},
		{"later-active.service", true}, {"later-inactive.service", false},
	}
	active := map[string]bool{}
	for _, item := range snapshot {
		active[item.Unit] = !item.Active
	}
	failures := map[string]error{
		"is-active observe-active.service":   errors.New("query unavailable"),
		"start start.service":                errors.New("start rejected"),
		"is-active observe-inactive.service": errors.New("query timed out"),
		"stop stop.service":                  errors.New("stop rejected"),
	}
	f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
		if err := failures[argv[1]+" "+argv[len(argv)-1]]; err != nil {
			return nascommon.CommandResult{}, true, err
		}
		unit := argv[len(argv)-1]
		if argv[1] == "is-active" {
			if active[unit] {
				return result(0), true, nil
			}
			return result(3), true, nil
		}
		active[unit] = argv[1] == "start"
		return result(0), true, nil
	}
	err := f.m.restoreUnitState(snapshot)
	text := fmt.Sprint(err)
	order := []string{
		"is-active observe-active.service: ", "start start.service: ", "is-active observe-inactive.service: ", "stop stop.service: ",
	}
	last := -1
	for _, fragment := range order {
		index := strings.Index(text, fragment)
		if index <= last {
			t.Fatalf("%q out of order in %q", fragment, text)
		}
		last = index
	}
	for _, fragment := range []string{"query unavailable", "start rejected", "query timed out", "stop rejected"} {
		mustFail(t, err, fragment)
	}
	if !active["later-active.service"] || active["later-inactive.service"] {
		t.Fatal("later units were not recovered")
	}
	failures = map[string]error{}
	mustNotFail(t, f.m.restoreUnitState(snapshot))
}

func TestExportCleanupRetainsPrimaryErrorAndAttemptsEveryUnit(t *testing.T) {
	for _, withPrimary := range []bool{false, true} {
		t.Run(fmt.Sprint("primary=", withPrimary), func(t *testing.T) {
			f := newFixture(t, "[]")
			f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
				switch argv[1] {
				case "is-active":
					return result(3), true, nil
				case "start":
					return result(1), true, nil
				}
				return result(0), true, nil
			}
			primary := errors.New("database preparation failed")
			f.m.fn.exportUnits = func() ([]string, error) { return []string{"one.service", "two.service"}, nil }
			f.m.fn.captureUnits = func([]string) (UnitSnapshot, error) {
				return UnitSnapshot{{"one.service", true}, {"two.service", true}}, nil
			}
			f.m.fn.stopUnits = func(UnitSnapshot) error { return nil }
			f.m.fn.prepareDatabase = func([]Authority, UnitSnapshot) error {
				if withPrimary {
					return primary
				}
				return nil
			}
			quiesce := true
			output := f.path("bundle.tar.gz")
			_, err := f.m.exportBundle(output, true, &quiesce)
			if err == nil {
				t.Fatal("recovery failure was swallowed")
			}
			calls := f.systemctlCalls()
			for _, unit := range []string{"one.service", "two.service"} {
				mustFail(t, err, unit)
				if !contains(calls, "start "+unit) {
					t.Errorf("%s was not restarted: %v", unit, calls)
				}
			}
			if withPrimary {
				mustFail(t, err, primary.Error())
				if !errors.Is(err, primary) {
					t.Fatal("primary error is not the cause")
				}
			} else if _, statErr := os.Stat(output); statErr != nil {
				t.Fatal("bundle was not published despite the export itself succeeding")
			}
		})
	}
}

func TestExportRestoresOriginalActiveUnitsAfterPartialStop(t *testing.T) {
	for _, failedUnit := range []string{"one.service", "two.service", "three.service"} {
		t.Run(failedUnit, func(t *testing.T) {
			f := newFixture(t, "[]")
			units := []string{"one.service", "two.service", "three.service", "inactive.service"}
			active := map[string]bool{"one.service": true, "two.service": true, "three.service": true}
			f.m.fn.exportUnits = func() ([]string, error) { return units, nil }
			failed := errors.New("stop acknowledgement failed")
			f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
				unit := argv[len(argv)-1]
				switch argv[1] {
				case "is-active":
					if !active[unit] {
						return result(3), true, nil
					}
				case "stop":
					active[unit] = false
					if unit == failedUnit {
						// systemd can stop other units through dependencies.
						active["one.service"] = false
						return result(1), true, failed
					}
				case "start":
					if unit == "inactive.service" {
						t.Fatal("started a previously inactive unit")
					}
					active[unit] = true
				}
				return result(0), true, nil
			}
			quiesce := true
			output := f.path("bundle.tar.gz")
			if manifest, err := f.m.exportBundle(output, true, &quiesce); manifest != nil || !errors.Is(err, failed) {
				t.Fatalf("export returned %v, %v, want stop failure", manifest, err)
			}
			if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("export published output after quiesce failure: %v", err)
			}
			for _, unit := range units[:3] {
				if !active[unit] {
					t.Errorf("%s was not restored", unit)
				}
			}
		})
	}
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func TestDatabasePreparationFailureRestoresStoppedUnits(t *testing.T) {
	f := newFixture(t, "[]")
	snapshot := UnitSnapshot{{"authentik.service", true}, {"postgresql.service", true}}
	f.m.fn.exportUnits = func() ([]string, error) { return snapshot.units(), nil }
	f.m.fn.captureUnits = func([]string) (UnitSnapshot, error) { return snapshot, nil }
	f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
		if argv[1] == "is-active" {
			return result(1), true, nil
		}
		return result(0), true, nil
	}
	f.m.fn.prepareDatabase = func([]Authority, UnitSnapshot) error { return stateErrorf("preparation failed") }
	quiesce := true
	_, err := f.m.exportBundle(f.path("bundle.tar.gz"), true, &quiesce)
	mustFail(t, err, "preparation failed")
	want := []string{
		"stop postgresql.service", "stop authentik.service", "is-active --quiet authentik.service", "start authentik.service",
		"is-active --quiet postgresql.service", "start postgresql.service",
	}
	if got := f.systemctlCalls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestRestoreRecoveryFailuresRetainPrimaryContext(t *testing.T) {
	for _, phase := range []string{"preparation", "rollback"} {
		t.Run(phase, func(t *testing.T) {
			f := newFixture(t, "")
			f.write("public", "saved", 0o644)
			registry := registryJSON(t, pathSpec("public", f.path("public"), false, false, "0640"))
			f.m.cfg.RegistryJSON = &registry
			bundle := f.path("bundle.tar.gz")
			f.export(bundle, false)
			f.write("public", "current", 0o644)
			primary := errors.New(phase + " primary failure")
			snapshot := UnitSnapshot{{"one.service", true}, {"two.service", true}, {"later.service", true}}
			f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
				switch {
				case argv[1] == "is-active":
					return result(3), true, nil
				case argv[1] == "start" && argv[2] != "later.service":
					return result(1), true, nil
				}
				return result(0), true, nil
			}
			f.m.fn.captureUnits = func([]string) (UnitSnapshot, error) { return snapshot, nil }
			f.m.fn.stopUnits = func(UnitSnapshot) error { return nil }
			realExport, realApply := f.m.exportBundle, f.m.applyExtracted
			f.m.fn.exportBundle = func(output string, sensitive bool, quiesce *bool) (*Manifest, error) {
				if phase == "preparation" {
					return nil, primary
				}
				return realExport(output, sensitive, quiesce)
			}
			applies := 0
			f.m.fn.applyExtracted = func(staging *Staging, manifest *Manifest, absence bool) error {
				applies++
				if applies == 1 {
					return primary
				}
				return realApply(staging, manifest, absence)
			}
			_, err := f.restore(bundle, RestoreOptions{})
			mustFail(t, err, primary.Error())
			if !errors.Is(err, primary) {
				t.Fatal("primary failure is not the cause")
			}
			calls := f.systemctlCalls()
			for _, item := range snapshot {
				if !contains(calls, "start "+item.Unit) {
					t.Errorf("%s was not started: %v", item.Unit, calls)
				}
			}
			journal := f.journal()
			if journal["status"] != "manual-recovery-required" || journal["primaryError"] != primary.Error() && phase == "preparation" {
				t.Fatalf("journal = %v", journal)
			}
			text := journal["rollbackError"].(string)
			if strings.Index(text, "one.service") > strings.Index(text, "two.service") {
				t.Fatalf("rollbackError out of order: %s", text)
			}
			if phase == "rollback" {
				if !reflect.DeepEqual(journal["unitSnapshot"], map[string]any{"one.service": true, "two.service": true, "later.service": true}) {
					t.Fatalf("unitSnapshot = %v", journal["unitSnapshot"])
				}
				if _, err := os.Stat(journal["rollbackBundle"].(string)); err != nil {
					t.Fatal("rollback bundle missing")
				}
			}
		})
	}
}

func TestRestoreUnitsHonorsGeneratedProfileList(t *testing.T) {
	f := newFixture(t, "")
	f.m.cfg.RestoreUnitsJSON = `["nas-protected-services.target","NetworkManager.service"]`
	units, err := f.m.restoreUnits()
	mustNotFail(t, err)
	if !reflect.DeepEqual(units, []string{"nas-protected-services.target", "NetworkManager.service"}) {
		t.Fatalf("units = %v", units)
	}
	for _, invalid := range []string{"not-json", `{"a":1}`, `[1]`, `[""]`, `["a b"]`, `["a","a"]`, `["-x"]`, `["a/b"]`} {
		f.m.cfg.RestoreUnitsJSON = invalid
		if _, err := f.m.restoreUnits(); !isStateError(err) {
			t.Errorf("%q accepted: %v", invalid, err)
		}
	}
	f.m.cfg.RestoreUnitsJSON = ""
	units, _ = f.m.restoreUnits()
	if len(units) != 5 || units[0] != "nas-protected-services.target" {
		t.Fatalf("defaults = %v", units)
	}
}

func TestRuntimeConsumersAreStartedBeforeReload(t *testing.T) {
	f := newFixture(t, "")
	snapshot := UnitSnapshot{{"nas-protected-services.target", false}, {"NetworkManager.service", true}, {"firewalld.service", true}}
	active := map[string]bool{}
	f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
		switch argv[0] + " " + argv[1] {
		case "systemctl is-active":
			if active[argv[3]] {
				return result(0), true, nil
			}
			return result(1), true, nil
		case "systemctl start":
			active[argv[2]] = true
		}
		return result(0), true, nil
	}
	mustNotFail(t, f.m.reapplyRuntimeConsumers(snapshot))
	calls := f.systemctlCalls()
	index := func(want string) int {
		for position, call := range calls {
			if call == want {
				return position
			}
		}
		t.Fatalf("%q missing from %v", want, calls)
		return -1
	}
	if index("start NetworkManager.service") > index("reload NetworkManager.service") || index("start firewalld.service") > index("reload firewalld.service") {
		t.Fatalf("a consumer was reloaded before it was started: %v", calls)
	}
	var processes [][]string
	for _, call := range f.calls {
		if call[0] != "systemctl" {
			processes = append(processes, call)
		}
	}
	if !reflect.DeepEqual(processes, [][]string{{"nmcli", "connection", "reload"}}) {
		t.Fatalf("processes = %v", processes)
	}
}

func TestRuntimeConsumerReapplyFailsIfNetworkProfilesCannotReload(t *testing.T) {
	f := newFixture(t, "")
	f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
		if argv[0] == "nmcli" {
			return result(1), true, nil
		}
		return result(0), true, nil
	}
	mustFail(t, f.m.reapplyRuntimeConsumers(UnitSnapshot{{"NetworkManager.service", true}}), "connection profile reload failed")
}

func TestExportQuiesceUnitPolicy(t *testing.T) {
	f := newFixture(t, "")
	effective := `{"services":{"managed-one":{"managed":true},"unmanaged":{"managed":false},"str":"x"},"derived":{"runtime":{"managed-one":{"ownerUnit":"one.service"},"unmanaged":{"ownerUnit":"two.service"},"gone":{"ownerUnit":"three.service"}}}}`
	mustNotFail(t, os.WriteFile(f.cfg.EffectivePath, []byte(effective), 0o600))

	empty := "[]"
	f.m.cfg.QuiesceUnitsJSON = &empty
	units, err := f.m.exportQuiesceUnits()
	mustNotFail(t, err)
	if len(units) != 0 {
		t.Fatalf("explicit empty policy returned %v", units)
	}
	f.m.cfg.QuiesceUnitsJSON = nil
	units, err = f.m.exportQuiesceUnits()
	mustNotFail(t, err)
	want := []string{
		"authentik.service", "authentik-worker.service", "nas-authentik-proxy-outpost.service", "postgresql.service",
		"nas-v2-timer-identity-sync-0.timer", "caddy.service", "one.service",
	}
	if !reflect.DeepEqual(units, want) {
		t.Fatalf("units = %v, want %v", units, want)
	}
	mustNotFail(t, os.WriteFile(f.cfg.EffectivePath, []byte(`{"services":{},"derived":{"runtime":{}}}`), 0o600))
	units, _ = f.m.exportQuiesceUnits()
	if !contains(units, "postgresql.service") || !contains(units, "nas-authentik-proxy-outpost.service") {
		t.Fatalf("units = %v", units)
	}
	mustNotFail(t, os.WriteFile(f.cfg.EffectivePath, []byte(`{"services":{}}`), 0o600))
	units, _ = f.m.exportQuiesceUnits()
	if len(units) != len(defaultQuiesceUnits) || !contains(units, "vaultwarden.service") {
		t.Fatalf("fallback units = %v", units)
	}
	// An owner unit reaches systemctl as an argument, so an option-like or
	// malformed name fails the export.
	for _, owner := range []string{"--now", "one", "a b.service", "../x.service"} {
		hostile := `{"services":{"m":{"managed":true}},"derived":{"runtime":{"m":{"ownerUnit":` + strconv.Quote(owner) + `}}}}`
		mustNotFail(t, os.WriteFile(f.cfg.EffectivePath, []byte(hostile), 0o600))
		if units, err := f.m.exportQuiesceUnits(); !isStateError(err) {
			t.Fatalf("owner unit %q accepted: %v, %v", owner, units, err)
		}
	}
	bad := "not-json"
	f.m.cfg.QuiesceUnitsJSON = &bad
	if _, err := f.m.exportQuiesceUnits(); !isStateError(err) {
		t.Fatalf("invalid policy accepted: %v", err)
	}
}

func TestDatabaseExportRestartsSnapshottedPostgreSQL(t *testing.T) {
	f := newFixture(t, "")
	registry := []Authority{authorityFor(t, databaseSpec())}
	mustNotFail(t, f.m.prepareDatabaseExport(registry, UnitSnapshot{{"authentik.service", true}, {"postgresql.service", true}}))
	if got := f.systemctlCalls(); !reflect.DeepEqual(got, []string{"start postgresql.service"}) {
		t.Fatalf("calls = %v", got)
	}
	mustFail(t, f.m.prepareDatabaseExport(registry, UnitSnapshot{{"postgresql.service", false}}), "PostgreSQL was not active")
	before := len(f.calls)
	mustNotFail(t, f.m.prepareDatabaseExport([]Authority{authorityFor(t, pathSpec("p", f.path("p"), false, false, "0750"))}, nil))
	if len(f.calls) != before {
		t.Fatal("path-only registries must not touch PostgreSQL")
	}
}
