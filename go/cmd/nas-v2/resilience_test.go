package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

const resilienceInput = `{"services":{
"good":{"name":"Good","enabled":true,"managed":true,"runtime":{"type":"oci","image":"docker.io/library/nginx:1"},
"workload":{"kind":"daemon","activation":"persistent"}},
"broken":{"name":"Broken","enabled":true,"managed":true,"runtime":{"type":"compose","source":"/nonexistent/compose.yaml"},
"workload":{"kind":"daemon","activation":"persistent"}}},
"derived":{"runtime":{"good":{"ownerUnit":"nas-v2-good.service"},"broken":{"ownerUnit":"nas-v2-broken.target"}}}}`

func TestBrokenApplicationIsLeftOutOnlyWhereItIsTolerated(t *testing.T) {
	options := systemdProjectionOptions{output: t.TempDir(), appRoot: t.TempDir(), runner: "/bin/nas-v2", systemctl: "/bin/systemctl"}
	if _, err := projectSystemd([]byte(resilienceInput), options); err == nil || !strings.Contains(err.Error(), `service "broken"`) {
		t.Fatalf("a change that breaks an application must be refused: %v", err)
	}
	for _, tc := range []struct {
		name    string
		applied *reconcileState
		allowed bool
	}{
		{"first apply after a boot", nil, true},
		{"left out by the boot", &reconcileState{reconcileLifecycle: reconcileLifecycle{Skipped: map[string]string{"broken": "x"}}}, true},
		{"ran before", &reconcileState{}, false},
	} {
		apply := managedApply{systemd: options}
		apply.tolerate(tc.applied)
		projection, err := projectSystemd([]byte(resilienceInput), apply.systemd)
		if (err == nil) != tc.allowed {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err != nil {
			continue
		}
		if !slices.Equal(projection.Manifest.StartUnits, []string{"nas-v2-good.service"}) || projection.Manifest.Skipped["broken"] == "" {
			t.Fatalf("%s: manifest %+v", tc.name, projection.Manifest)
		}
		for path := range projection.Files {
			if strings.Contains(path, "broken") {
				t.Fatalf("%s: a partial projection was kept: %s", tc.name, path)
			}
		}
	}
}

func TestGenerationPathDoesNotCountAsAChange(t *testing.T) {
	root := t.TempDir()
	var hashes []string
	for _, name := range []string{"one", "two"} {
		generation := filepath.Join(root, name)
		if err := os.MkdirAll(generation, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(generation, "nas-v2-vm.service")
		if err := os.WriteFile(path, []byte("[Service]\nExecStart=/bin/nas-v2 vm-start --config "+generation+"/descriptors/vm.json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		hash, err := generatedFileHash(path, []string{filepath.Join(root, "two"), filepath.Join(root, "one")})
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, hash)
	}
	if hashes[0] != hashes[1] {
		t.Fatal("the same unit in another generation must not restart its service")
	}
}

func TestPruneKeepsTheGenerationOfLiveUnits(t *testing.T) {
	root := t.TempDir()
	generations := filepath.Join(root, "generations")
	for _, letter := range []string{"a", "b", "c", "d"} {
		if err := os.MkdirAll(filepath.Join(generations, strings.Repeat(letter, 40)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	current := filepath.Join(root, "current")
	if err := os.Symlink(filepath.Join(generations, strings.Repeat("d", 40)), current); err != nil {
		t.Fatal(err)
	}
	live := strings.Repeat("a", 40)
	state := &reconcileState{QuadletLinks: map[string]string{"x.container": filepath.Join(generations, live, "systemd/quadlet/x.container")}}
	removed, err := pruneGenerations(generations, current, 1, state.generationsInUse(generations))
	if err != nil || len(removed) != 2 || slices.Contains(removed, filepath.Join(generations, live)) {
		t.Fatalf("removed %q (%v)", removed, err)
	}
}

func TestBudgetCountsImagesButBoundsTheGuard(t *testing.T) {
	services := map[string]budgetService{}
	for _, id := range strings.Split("abcdefghijklmnopqrst", "") {
		service := budgetService{}
		service.Runtime.Type = "oci"
		services[id] = service
	}
	budget, err := calculateApplyBudget(services, budgetPrevious{})
	if err != nil || budget.CommandSeconds < appmodel.ContainerStartSeconds || budget.TransactionSeconds != appmodel.GuardLimitSeconds {
		t.Fatalf("%+v %v", budget, err)
	}
	disabled := budgetService{Enabled: new(bool)}
	disabled.Runtime.Type = "oci"
	budget, err = calculateApplyBudget(map[string]budgetService{"off": disabled}, budgetPrevious{})
	if err != nil || budget.CommandSeconds != appmodel.MinimumActivationSeconds {
		t.Fatalf("a disabled application was charged: %+v %v", budget, err)
	}
}

func TestStopPowersOffAGuestThatIgnoresTheRequest(t *testing.T) {
	log := filepath.Join(t.TempDir(), "calls")
	vm := fakeVirsh(t, `echo "$1" >> `+log+`; if [ "$1" = domstate ]; then echo running; fi`)
	if err := vm.stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(log)
	if !strings.HasSuffix(string(calls), "destroy\n") {
		t.Fatalf("calls %q", calls)
	}
}

func TestFailedApplyReportsItsCause(t *testing.T) {
	dir := t.TempDir()
	journal := filepath.Join(dir, "journalctl")
	control := managedControl{systemctl: filepath.Join(dir, "systemctl"), journalctl: journal, unit: "x.service"}
	id := strings.Repeat("0a", 16)
	for path, script := range map[string]string{
		control.systemctl: "echo " + id,
		journal:           `case "$*" in *` + id + `) printf 'Starting\nV2 reconcile failed: service "x": no source\nother\n';; esac`,
	} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if reason := control.failure(t.Context()); reason != `service "x": no source` {
		t.Fatalf("reason %q", reason)
	}
}

func TestStatusShowsTheContainersOfAComposeApplication(t *testing.T) {
	row := statusObject{"effectiveMode": "always", "workloadKind": "daemon", "units": []statusObject{
		{"unit": "nas-v2-a.target", "role": "owner"}, {"unit": "nas-v2-a-web.service", "role": "container"},
	}}
	enrichServiceStatus(row, map[string]map[string]string{
		"nas-v2-a.target":      {"LoadState": "loaded", "ActiveState": "active"},
		"nas-v2-a-web.service": {"LoadState": "loaded", "ActiveState": "failed"},
	}, "now")
	if row["stateLabel"] != "Failed" {
		raw, _ := json.Marshal(row)
		t.Fatalf("a dead container is hidden: %s", raw)
	}
}

func TestStatusKeepsTheRowsOfReadableApplications(t *testing.T) {
	options := splitEditorFixture(t)
	if err := os.WriteFile(filepath.Join(options.spec, "beta.yaml"), []byte("services: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := compiledStatus(options.spec, options.schema, "")
	if err != nil {
		t.Fatal(err)
	}
	rows := result["services"].([]statusObject)
	if len(rows) != 1 || rows[0]["id"] != "alpha" || !strings.Contains(result["error"].(string), "beta") {
		t.Fatalf("%v", result)
	}
}
