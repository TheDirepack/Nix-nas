package nasstate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// networkFixture has a network profile authority and an application
// authority, both non-sensitive.
func networkFixture(t *testing.T) (f *fixture, profile, app string) {
	f = newFixture(t, "")
	profile, app = f.path("profile"), f.path("app")
	registry := registryJSON(t,
		pathSpec("networkmanager", profile, false, false, "0640"),
		pathSpec("application", app, false, false, "0600"),
	)
	f.m.cfg.RegistryJSON = &registry
	f.m.cfg.RestoreUnitsJSON = `["NetworkManager.service","firewalld.service","app.service"]`
	return f, profile, app
}

func TestExternalNetworkEditAfterPolicyCheckDoesNotAffectApplicationRestore(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(map[bool]string{false: "unchanged", true: "changed"}[changed], func(t *testing.T) {
			f, profile, app := networkFixture(t)
			f.write("profile", "saved network", 0o640)
			f.write("app", "saved application", 0o600)
			bundle := f.path("config.tar.gz")
			f.export(bundle, false)
			if changed {
				f.write("app", "current application", 0o600)
			}
			check := f.m.requireNetworkRestoreAcknowledgement
			f.m.fn.networkAck = func(staging *Staging, manifest *Manifest, allowed bool) (bool, error) {
				ack, err := check(staging, manifest, allowed)
				mustNotFail(t, os.WriteFile(profile, []byte("external network edit"), 0o640))
				return ack, err
			}
			f.m.fn.captureUnits = func([]string) (UnitSnapshot, error) { return UnitSnapshot{{"app.service", true}}, nil }
			stops, captures := 0, 0
			f.m.fn.stopUnits = func(UnitSnapshot) error { stops++; return nil }
			f.m.fn.reapplyConsumers = func(UnitSnapshot) error { return nil }
			realExport := f.m.exportBundle
			f.m.fn.exportBundle = func(output string, sensitive bool, quiesce *bool) (*Manifest, error) {
				captures++
				return realExport(output, sensitive, quiesce)
			}
			result, err := f.restore(bundle, RestoreOptions{})
			mustNotFail(t, err)
			if !result.OK || f.read(profile) != "external network edit" || f.read(app) != "saved application" {
				t.Fatalf("result=%+v profile=%q app=%q", result, f.read(profile), f.read(app))
			}
			if changed && (stops != 1 || captures != 1) {
				t.Fatalf("stops=%d captures=%d", stops, captures)
			}
			if !changed && (!result.Skipped || stops != 0 || captures != 0) {
				t.Fatalf("result=%+v stops=%d captures=%d", result, stops, captures)
			}
		})
	}
}

func TestNetworkComparisonErrorRemainsDiagnosableAndRequiresAcknowledgement(t *testing.T) {
	f := newFixture(t, registryJSON(t, pathSpec("networkmanager", "/etc/NetworkManager/system-connections", true, false, "0700")))
	manifest := &Manifest{Entries: []Entry{{Name: an("networkmanager"), Status: StatusCaptured, Payload: memberOf("payload/network")}}}
	staging := &Staging{dir: "/staging"}
	failure := errors.New("network profile read denied")
	f.m.fn.contentMatches = func(string, string) (bool, error) { return false, failure }
	_, err := f.m.requireNetworkRestoreAcknowledgement(staging, manifest, false)
	mustFail(t, err, "network profile read denied", "allow-network-disconnect")
	if !errors.Is(err, failure) {
		t.Fatal("comparison failure is not the cause")
	}
	acknowledged, err := f.m.requireNetworkRestoreAcknowledgement(staging, manifest, true)
	mustNotFail(t, err)
	if !acknowledged {
		t.Fatal("acknowledgement was not honored")
	}
}

func TestFailedApplicationRestorePreservesALaterExternalNetworkChange(t *testing.T) {
	f, profile, app := networkFixture(t)
	f.write("profile", "same network", 0o640)
	f.write("app", "saved application config", 0o600)
	bundle := f.path("config.tar.gz")
	f.export(bundle, false)
	f.write("app", "current application config", 0o600)
	var captured [][]string
	var stopped, reapplied []UnitSnapshot
	snapshot := UnitSnapshot{{"app.service", true}}
	f.m.fn.captureUnits = func(units []string) (UnitSnapshot, error) {
		captured = append(captured, units)
		return snapshot, nil
	}
	f.m.fn.stopUnits = func(s UnitSnapshot) error { stopped = append(stopped, s); return nil }
	f.m.fn.reapplyConsumers = func(s UnitSnapshot) error {
		reapplied = append(reapplied, s)
		if len(reapplied) == 1 {
			mustNotFail(t, os.WriteFile(profile, []byte("external network change"), 0o640))
			return stateErrorf("application restart failed")
		}
		return nil
	}
	_, err := f.restore(bundle, RestoreOptions{})
	mustFail(t, err, "application restart failed")
	if !reflect.DeepEqual(captured, [][]string{{"app.service"}, {"app.service"}}) ||
		!reflect.DeepEqual(stopped, []UnitSnapshot{snapshot, snapshot}) || !reflect.DeepEqual(reapplied, []UnitSnapshot{snapshot, snapshot}) {
		t.Fatalf("captured=%v stopped=%v reapplied=%v", captured, stopped, reapplied)
	}
	if f.read(app) != "current application config" || f.read(profile) != "external network change" {
		t.Fatalf("app=%q profile=%q", f.read(app), f.read(profile))
	}
	if f.journal()["status"] != "failed-rolled-back" {
		t.Fatalf("journal = %v", f.journal())
	}
}

func TestApplicationRestoreDoesNotRewriteOrStopUnchangedNetworkState(t *testing.T) {
	f, profile, app := networkFixture(t)
	f.write("profile", "same network", 0o640)
	f.write("app", "saved application config", 0o600)
	bundle := f.path("config.tar.gz")
	f.export(bundle, false)
	f.write("app", "changed application config", 0o600)
	info, err := os.Stat(profile)
	mustNotFail(t, err)
	var captured [][]string
	var stopped []UnitSnapshot
	f.m.fn.captureUnits = func(units []string) (UnitSnapshot, error) {
		captured = append(captured, units)
		return UnitSnapshot{{"app.service", true}}, nil
	}
	f.m.fn.stopUnits = func(s UnitSnapshot) error { stopped = append(stopped, s); return nil }
	f.m.fn.reapplyConsumers = func(UnitSnapshot) error { return nil }
	result, err := f.restore(bundle, RestoreOptions{})
	mustNotFail(t, err)
	if !result.OK || !reflect.DeepEqual(captured, [][]string{{"app.service"}}) || len(stopped) != 1 {
		t.Fatalf("result=%+v captured=%v stopped=%v", result, captured, stopped)
	}
	after, err := os.Stat(profile)
	mustNotFail(t, err)
	if f.read(app) != "saved application config" || !after.ModTime().Equal(info.ModTime()) {
		t.Fatal("unchanged network state was rewritten")
	}
}

func TestNetworkRestoreRequiresAcknowledgementBeforeAnyMutation(t *testing.T) {
	f := newFixture(t, "")
	network := f.path("connections")
	mustNotFail(t, os.Mkdir(network, 0o755))
	profile := filepath.Join(network, "lan.nmconnection")
	mustNotFail(t, os.WriteFile(profile, []byte("old network configuration"), 0o600))
	registry := registryJSON(t, pathSpec("networkmanager", network, false, false, "0750"))
	f.m.cfg.RegistryJSON = &registry
	bundle := f.path("network.tar.gz")
	f.export(bundle, false)
	mustNotFail(t, os.WriteFile(profile, []byte("current network configuration"), 0o600))
	exports, captures := 0, 0
	realExport := f.m.exportBundle
	f.m.fn.exportBundle = func(output string, sensitive bool, quiesce *bool) (*Manifest, error) {
		exports++
		return realExport(output, sensitive, quiesce)
	}
	f.m.fn.captureUnits = func([]string) (UnitSnapshot, error) { captures++; return nil, nil }
	_, err := f.restore(bundle, RestoreOptions{})
	mustFail(t, err, "allow-network-disconnect")
	if exports != 0 || captures != 0 || f.read(profile) != "current network configuration" {
		t.Fatalf("exports=%d captures=%d profile=%q", exports, captures, f.read(profile))
	}
	f.m.fn.reapplyConsumers = func(UnitSnapshot) error { return nil }
	f.m.fn.journalUpdate = f.m.restoreJournalUpdate
	// A failed restore leaves a terminal journal, so the retry may proceed.
	result, err := f.restore(bundle, RestoreOptions{AllowNetworkDisconnect: true})
	mustNotFail(t, err)
	if !result.OK || f.read(profile) != "old network configuration" {
		t.Fatalf("result=%+v profile=%q", result, f.read(profile))
	}
}

func TestUnchangedNetworkRestoreNeedsNoDisconnectionAcknowledgement(t *testing.T) {
	f := newFixture(t, "")
	profile := f.write("profile", "same configuration", 0o644)
	registry := registryJSON(t, pathSpec("networkmanager", profile, false, false, "0750"))
	f.m.cfg.RegistryJSON = &registry
	bundle := f.path("network.tar.gz")
	f.export(bundle, false)
	f.m.fn.captureUnits = func([]string) (UnitSnapshot, error) { return nil, nil }
	result, err := f.restore(bundle, RestoreOptions{})
	mustNotFail(t, err)
	if !result.Skipped {
		t.Fatalf("result = %v", result)
	}
}

func TestNetworkAcknowledgementDetectsAbsentAuthorityConflicts(t *testing.T) {
	f := newFixture(t, "")
	profile := f.path("profile")
	registry := registryJSON(t, pathSpec("networkmanager", profile, false, true, "0750"))
	f.m.cfg.RegistryJSON = &registry
	manifest := &Manifest{Entries: []Entry{{Name: an("networkmanager"), Status: StatusAbsent}}}
	staging := &Staging{dir: "/staging"}
	acknowledged, err := f.m.requireNetworkRestoreAcknowledgement(staging, manifest, false)
	mustNotFail(t, err)
	if acknowledged {
		t.Fatal("no change must not need acknowledgement")
	}
	mustNotFail(t, os.WriteFile(profile, []byte("appeared"), 0o644))
	_, err = f.m.requireNetworkRestoreAcknowledgement(staging, manifest, false)
	mustFail(t, err, "allow-network-disconnect")
}

func TestRestoreManifestFreezesUnacknowledgedNetworkAuthorities(t *testing.T) {
	manifest := &Manifest{Entries: []Entry{{Name: an("networkmanager"), Status: StatusCaptured}, {Name: an("firewall"), Status: StatusAbsent}, {Name: an("other"), Status: StatusCaptured}}}
	frozen := restoreManifestForNetworkPolicy(manifest, false)
	got := []Status{frozen.Entries[0].Status, frozen.Entries[1].Status, frozen.Entries[2].Status}
	if !reflect.DeepEqual(got, []Status{StatusSkipped, StatusSkipped, StatusCaptured}) || manifest.Entries[0].Status != StatusCaptured {
		t.Fatalf("statuses = %v (original %v)", got, manifest.Entries[0].Status)
	}
	if restoreManifestForNetworkPolicy(manifest, true) != manifest {
		t.Fatal("acknowledged changes must keep the manifest")
	}
}
