package cockpitapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/syslog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func (e *testEnv) quietOverview() {
	e.managed()
	e.host.on([]string{"nas-setup", "status"}, ok(`{}`), nil)
	e.host.on([]string{"nas-update"}, ok(`{}`), nil)
	e.host.on([]string{"systemctl", "show"}, ok(""), nil)
}

// zpoolStatus is an answer of zpool status -j about one pool with one disk.
func zpoolStatus(state string, damaged int) string {
	return fmt.Sprintf(`{"pools":{"tank":{"state":%q,"status":"what ZFS says","error_count":%d,"vdevs":{"tank":{"vdevs":{"sda":{"name":"sda","vdev_type":"disk","state":%[1]q}}}}}}}`, state, damaged)
}

func TestOverviewPreservesUnknownFailedUnitAndPoolProbes(t *testing.T) {
	for _, test := range []struct {
		code    int
		output  string
		healthy any
	}{{1, "", nil}, {0, `{"pools":{}}`, nil}, {0, zpoolStatus("DEGRADED", 0), false}, {0, zpoolStatus("ONLINE", 1), false}, {0, zpoolStatus("ONLINE", 0), true}} {
		env := newTestEnv(t)
		env.quietOverview()
		env.host.on([]string{"zpool"}, nascommon.CommandResult{ReturnCode: test.code, Stdout: test.output}, nil)
		env.host.on([]string{"zfs"}, nascommon.CommandResult{ReturnCode: test.code, Stdout: test.output}, nil)
		env.host.on([]string{"systemctl", "--failed"}, nascommon.CommandResult{ReturnCode: test.code, Stdout: test.output}, nil)
		value, err := env.app.overview()
		if err != nil {
			t.Fatal(err)
		}
		doc := decode(t, value)
		pool := doc["storage"].(map[string]any)
		if pool["healthy"] != test.healthy || (pool["notice"] == "what ZFS says") != (test.healthy == false) {
			t.Fatalf("code %d output %q: healthy %v", test.code, test.output, pool)
		}
		caps, _ := pool["capabilities"].(map[string]any)
		if caps["snapshots"] != "zfs-snapshot" || caps["scrub"] != "zfs-scrub" || caps["replication"] != "zfs-send" {
			t.Fatalf("missing storage capabilities: %v", caps)
		}
		status := doc["failedUnitsStatus"].(map[string]any)
		if test.code != 0 {
			if doc["failedUnits"] != nil || status["state"] != "unknown" {
				t.Fatalf("failed units should be unknown: %v", doc)
			}
		} else if _, ok := doc["failedUnits"].([]any); !ok {
			t.Fatalf("failed units not a list: %#v", doc["failedUnits"])
		}
		if status["checkedAt"] == "" {
			t.Fatal("missing checkedAt")
		}
	}
}

func TestOverviewReportsBackupStatusAndContainsItsFailure(t *testing.T) {
	env := newTestEnv(t)
	env.quietOverview()
	env.host.on([]string{"zpool"}, ok(zpoolStatus("ONLINE", 0)), nil)
	env.host.on([]string{"zfs"}, ok(""), nil)
	env.host.on([]string{"systemctl", "--failed"}, ok(""), nil)
	backup := map[string]any{"ok": false, "rows": []any{map[string]any{"id": "repository"}}}
	env.app.BackupStatus = func() (json.RawMessage, error) { return json.RawMessage(mustJSON(t, backup)), nil }
	view, _ := env.app.overview()
	if !reflect.DeepEqual(decode(t, view)["backup"], decode(t, map[string]any{"b": backup})["b"]) {
		t.Fatalf("backup %s", view.Backup)
	}
	env.app.BackupStatus = func() (json.RawMessage, error) { return nil, errors.New("boom") }
	view, _ = env.app.overview()
	row := decode(t, view)["backup"].(map[string]any)
	message, _ := row["error"].(string)
	if row["ok"] != false || !strings.Contains(message, "reference") || strings.Contains(message, "boom") {
		t.Fatalf("backup failure leaked: %v", row)
	}
}

func TestOverviewPassesOnTheAreasOfTheDoctor(t *testing.T) {
	const area = `{"id":"backup","label":"Backup","state":"stale","summary":"The last backup is old"}`
	for name, test := range map[string]struct {
		code   int
		output string
		want   string
	}{
		"critical finding":   {2, `{"status":"critical","checks":[{"secret":"x"}],"areas":[` + area + `]}`, area},
		"command not found":  {127, "", ""},
		"failed without one": {1, "nas-doctor: cannot run", ""},
		"no areas":           {0, `{"status":"ok","areas":[]}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.host.on([]string{"nas-doctor", "--json"}, nascommon.CommandResult{ReturnCode: test.code, Stdout: test.output}, nil)
			value, err := env.app.healthStatus()
			if (err == nil) != (test.want != "") {
				t.Fatalf("error %v", err)
			}
			if err == nil && string(value) != `{"areas":[`+test.want+`]}` {
				t.Fatalf("health %s", value)
			}
		})
	}
}

func TestOverviewAggregatesServicesAndProbeFailures(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"nas-managed-services-control", "status"},
		ok(`{"services":[{"id":"demo","units":[{"unit":"demo.service"},{"bad":true}]}]}`), nil)
	env.host.on([]string{"nas-setup", "status"}, ok(`{"status":"ready"}`), nil)
	env.host.on([]string{"nas-update"}, ok(`{"ok":true}`), nil)
	env.host.on([]string{"systemctl", "show"}, ok("Id=demo.service\nActiveState=active\n"), nil)
	env.host.on([]string{"zpool"}, ok(zpoolStatus("ONLINE", 0)), nil)
	env.host.on([]string{"zfs"}, ok("1000\n3000"), nil)
	env.host.on([]string{"systemctl", "--failed"}, ok(""), nil)
	if err := os.WriteFile(env.app.Cfg.ReadyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.app.Cfg.TokenWarningPath, []byte(" warning \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	view, err := env.app.overview()
	if err != nil {
		t.Fatal(err)
	}
	result := decode(t, view)
	if result["host"] != "nas-host" || result["protectedReady"] != true || result["authentikTokenWarning"] != "warning" {
		t.Fatalf("unexpected header fields: %v", result)
	}
	if pool := result["storage"].(map[string]any); pool["healthy"] != true || pool["used"] != 1000.0 || pool["free"] != 3000.0 || pool["backend"] != "zfs" {
		t.Fatalf("pool should be healthy: %v", result["storage"])
	}
	shows := env.host.callsFor("systemctl", "show")
	if len(shows) != 1 {
		t.Fatalf("systemctl show calls: %v", shows)
	}
	if got := shows[0].argv[3:]; len(got) != 16 || len(slices.Compact(slices.Sorted(slices.Values(got)))) != 16 {
		t.Fatalf("duplicate or missing units: %v", got)
	}
	if links := result["links"].(map[string]any); links["docs"] == "" {
		t.Fatal("missing links")
	}

	env = newTestEnv(t)
	env.quietOverview()
	env.host.on([]string{"nas-setup", "status"}, nascommon.CommandResult{}, errors.New("probe failed"))
	env.host.on([]string{"zpool"}, nascommon.CommandResult{ReturnCode: 1, Stderr: "offline"}, nil)
	env.host.on([]string{"zfs"}, nascommon.CommandResult{ReturnCode: 1}, nil)
	env.host.on([]string{"systemctl", "--failed"}, nascommon.CommandResult{ReturnCode: 1}, nil)
	view, _ = env.app.overview()
	result = decode(t, view)
	setup := result["setup"].(map[string]any)
	if setup["ok"] != false || !strings.Contains(setup["error"].(string), "reference") {
		t.Fatalf("setup probe failure: %v", setup)
	}
	if result["storage"].(map[string]any)["healthy"] != nil {
		t.Fatalf("a failed pool probe must report unknown health: %v", result["storage"])
	}
	if result["storage"].(map[string]any)["stateLabel"] != "Status unavailable" {
		t.Fatalf("state label %v", result["storage"])
	}
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func TestOverviewTreatsAnUnstartableProbeCommandAsUnavailable(t *testing.T) {
	env := newTestEnv(t)
	env.quietOverview()
	env.host.on([]string{"zpool"}, nascommon.CommandResult{}, errors.New("not installed"))
	env.host.on([]string{"zfs"}, ok(""), nil)
	env.host.on([]string{"systemctl", "--failed"}, ok(""), nil)
	view, _ := env.app.overview()
	pool := decode(t, view)["storage"].(map[string]any)
	if _, known := pool["used"]; known || pool["stateLabel"] != "Status unavailable" || pool["healthy"] != nil {
		t.Fatalf("unexpected storage report: %v", pool)
	}
}

func TestOverviewUsesOneManagedStatusSnapshotForOperationRows(t *testing.T) {
	for name, first := range map[string]string{
		"job": `{"services":[` + mustJSON(t, jobRow("first", "first.service")) + `]}`, "empty": `{"services":[]}`, "none": `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.host.on([]string{"nas-setup", "status"}, ok(`{}`), nil)
			env.host.on([]string{"nas-update"}, ok(`{}`), nil)
			env.host.on([]string{"systemctl"}, ok(""), nil)
			env.host.on([]string{"zpool"}, ok(""), nil)
			env.host.on([]string{"zfs"}, ok(""), nil)
			env.host.on([]string{"nas-managed-services-control", "status"}, ok(first), nil)
			view, err := env.app.overview()
			if err != nil {
				t.Fatal(err)
			}
			if n := len(env.host.callsFor("nas-managed-services-control", "status")); n != 1 {
				t.Fatalf("managed status fetched %d times", n)
			}
			conflicts := view.Operations.ConflictsByAction
			want := 1
			if name == "job" {
				want = 2
			}
			if _, ok := conflicts["protected-restart"]; !ok || len(conflicts) != want {
				t.Fatalf("conflicts %v", conflicts)
			}
		})
	}
}

func TestManagedServicesStatusFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name   string
		result nascommon.CommandResult
		err    error
		okFlag bool
		text   string
	}{
		{"nonzero", nascommon.CommandResult{ReturnCode: 1, Stderr: "bad"}, nil, false, "Operation failed"},
		{"invalid json", ok("not-json"), nil, false, "invalid JSON"},
		{"no services", ok("{}"), nil, false, "no service list"},
		{"services wrong type", ok(`{"services":{}}`), nil, false, "no service list"},
		{"row wrong type", ok(`{"services":["x"]}`), nil, false, "no service list"},
		{"flag wrong type", ok(`{"services":[{"id":"a","managed":"yes"}]}`), nil, false, "no service list"},
		{"unavailable", nascommon.CommandResult{}, errors.New("missing"), false, "is unavailable"},
		{"explicit false", ok(`{"services":[],"ok":false}`), nil, false, ""},
		{"success", ok(`{"services":[]}`), nil, true, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.host.on([]string{"nas-managed-services-control"}, test.result, test.err)
			value := decode(t, env.app.managedServicesStatus())
			if value["ok"] != test.okFlag {
				t.Fatalf("ok %v: %v", value["ok"], value)
			}
			if message, _ := value["error"].(string); !strings.Contains(message, test.text) {
				t.Fatalf("error %q lacks %q", message, test.text)
			}
			if !test.okFlag && test.text != "" {
				if services, ok := value["services"].([]any); !ok || len(services) != 0 {
					t.Fatalf("failure must carry an empty service list: %v", value)
				}
			}
		})
	}
}

func TestManagedStatusKeepsUnknownFieldsForTheUI(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"nas-managed-services-control"}, ok(`{"services":[{"id":"a","label":"A","extra":{"k":1}}],"generation":7}`), nil)
	value := decode(t, env.app.managedServicesStatus())
	service := value["services"].([]any)[0].(map[string]any)
	if value["generation"] != float64(7) || service["label"] != "A" || value["ok"] != true {
		t.Fatalf("fields lost: %v", value)
	}
}

func TestPortalEntriesAcceptOnlyTheV2Projection(t *testing.T) {
	env := newTestEnv(t)
	path := env.app.Cfg.PortalModel
	if got := env.app.portalEntries(); len(got) != 0 {
		t.Fatalf("missing file: %v", got)
	}
	for _, text := range []string{
		"{",
		`{"source":"legacy","entries":[{"id":"bad"}]}`,
		`{"schemaVersion":1,"source":"managed-services-v2","entries":[]}`,
		`{"schemaVersion":2.0,"source":"managed-services-v2","entries":[]}`,
		`{"schemaVersion":2,"source":"managed-services-v2","entries":{}}`,
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := env.app.portalEntries(); len(got) != 0 {
			t.Fatalf("%s accepted: %s", text, got)
		}
	}
	text := `{"schemaVersion":2,"source":"managed-services-v2","entries":["bad",{"url":"https://photos.example/","name":"Good"},{"id":"files.web","url":"/shares/"}]}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	got := env.app.portalEntries()
	if len(got) != 2 || !strings.Contains(string(got[0]), "Good") || !strings.Contains(string(got[1]), "files.web") {
		t.Fatalf("entries %s", got)
	}
}

func TestStaticLinksAreSameOriginPaths(t *testing.T) {
	env := newTestEnv(t)
	links := env.app.staticLinks()
	for name, link := range links {
		if !strings.HasPrefix(link, "/") || strings.HasPrefix(link, "//") {
			t.Fatalf("%s: %q", name, link)
		}
	}
	if links["scheduler"] != "/cockpit/system/services#/?type=timer" || links["accountSettings"] != "/settings/" ||
		links["docs"] != "/cockpit/cockpit/@localhost/nas/docs/index.html" {
		t.Fatalf("unexpected links %v", links)
	}
	if _, ok := links["virtualMachines"]; ok {
		t.Fatal("link to a page that is not installed")
	}
	pages := t.TempDir()
	env.app.Cfg.PagesDirectory = pages
	if err := os.CopyFS(filepath.Join(pages, "machines"), fstest.MapFS{"manifest.json": {}}); err != nil {
		t.Fatal(err)
	}
	if env.app.staticLinks()["virtualMachines"] != "/cockpit/@localhost/machines" {
		t.Fatal("installed page has no link")
	}
}

func TestOverviewReportsWhetherTheDiagnosticsPagesAreServed(t *testing.T) {
	for _, tc := range []struct {
		value string
		set   bool
		want  bool
	}{{"1", true, true}, {"0", true, false}, {"", false, false}} {
		env := newTestEnv(t)
		env.app.Cfg.DiagnosticsWeb = ConfigFromLookup(func(key string) (string, bool) {
			return tc.value, tc.set && key == "NAS_DIAGNOSTICS_WEB"
		}).DiagnosticsWeb
		view, err := env.app.overview()
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]any
		if err := json.Unmarshal(mustMarshal(view), &document); err != nil {
			t.Fatal(err)
		}
		if document["diagnosticsWeb"] != tc.want {
			t.Fatalf("NAS_DIAGNOSTICS_WEB=%q (set %v): diagnosticsWeb is %v", tc.value, tc.set, document["diagnosticsWeb"])
		}
	}
}

func TestOperationStateExposesLifecycleConflicts(t *testing.T) {
	env := newTestEnv(t)
	env.app.OperationState = func() (oplock.State, error) {
		return oplock.State{BusyClasses: []string{"runtime"}, Active: []oplock.ActiveInfo{}}, nil
	}
	env.managed(jobRow("identity-sync", "nas-identity-sync.service"))
	result := env.app.operationState(env.app.managedServicesStatus())
	if !reflect.DeepEqual(result.ManagedServicesConflicts, []string{"runtime"}) {
		t.Fatalf("conflicts %v", result.ManagedServicesConflicts)
	}
	if !reflect.DeepEqual(result.ConflictsByAction["identity-sync"], []string{"runtime"}) ||
		!reflect.DeepEqual(result.ConflictsByAction["protected-restart"], []string{"identity", "runtime"}) {
		t.Fatalf("conflictsByAction %v", result.ConflictsByAction)
	}
	if _, ok := decode(t, result)["workerOwnedActions"]; ok {
		t.Fatal("legacy workerOwnedActions returned")
	}
}

func TestUnsafeOperationCoordinatorDoesNotBreakTheOverview(t *testing.T) {
	env := newTestEnv(t)
	env.app.OperationState = func() (oplock.State, error) {
		return oplock.State{}, errors.New("operation root grants access to other users")
	}
	result := env.app.operationState(failedManaged("x"))
	if len(result.BusyClasses) != 0 || !strings.Contains(result.Error, "operation root") || len(result.ManagedServicesConflicts) != 0 {
		t.Fatalf("%+v", result)
	}
}

func TestStandaloneOperationsFetchStatusOnce(t *testing.T) {
	env := newTestEnv(t)
	env.managed()
	if _, err := env.app.Operations(); err != nil {
		t.Fatal(err)
	}
	if n := len(env.host.callsFor("nas-managed-services-control", "status")); n != 1 {
		t.Fatalf("status fetched %d times", n)
	}
}

func TestManagedJobsRequireVerifiedAvailableOwnedJobs(t *testing.T) {
	env := newTestEnv(t)
	mutate := func(key string, value any) map[string]any {
		row := jobRow(key, key+".service")
		row[key] = value
		return row
	}
	service := jobRow("service", "service.service")
	service["workloadKind"] = "service"
	noOwner := jobRow("noowner", "noowner.service")
	noOwner["units"] = []any{map[string]any{"unit": "x.service", "role": "member"}}
	badID := jobRow("BAD", "bad.service")
	optionUnit := jobRow("option", "--now")
	env.managed(
		jobRow("zeta", "zeta.service"), jobRow("alpha", "alpha.service"),
		mutate("managed", false), mutate("effective", false), mutate("available", false),
		mutate("runtimeAvailable", false), mutate("verified", false), service, noOwner, badID, optionUnit,
	)
	jobs := env.app.managedServicesStatus().Jobs()
	if len(jobs) != 2 || jobs[0].ID.String() != "alpha" || jobs[1].ID.String() != "zeta" || jobs[0].Owner.String() != "alpha.service" {
		t.Fatalf("jobs %v", jobs)
	}
}

func TestAStalledServiceStatusDoesNotBlankTheOverview(t *testing.T) {
	env := newTestEnv(t)
	env.quietOverview()
	release := make(chan struct{})
	defer close(release)
	runner := env.app.Runner
	env.app.Runner = func(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error) {
		if argv[0] == "nas-managed-services-control" {
			<-release
		}
		return runner(argv, opts)
	}
	env.app.ProbeTimeout = 50 * time.Millisecond
	view, err := env.app.overview()
	if err != nil {
		t.Fatal(err)
	}
	result := decode(t, view)
	if managed := result["managedServices"].(map[string]any); managed["ok"] != false || !strings.Contains(managed["error"].(string), "in time") {
		t.Fatalf("managed %v", managed)
	}
	if result["storage"] == nil || result["services"].(map[string]any)["ok"] == false {
		t.Fatalf("other probes were lost: %v", result)
	}
}

func TestServiceStatesHandleEmptyFailureAndMemoryValues(t *testing.T) {
	env := newTestEnv(t)
	if got, _ := env.app.serviceStates(nil); len(got) != 0 {
		t.Fatal(got)
	}
	unit := func(name string) syspath.Unit { return syspath.MustUnit(name) }
	env.host.on([]string{"systemctl", "show"}, nascommon.CommandResult{ReturnCode: 1}, nil)
	if got, _ := env.app.serviceStates([]syspath.Unit{unit("a.service")}); len(got) != 0 {
		t.Fatal(got)
	}
	env = newTestEnv(t)
	output := "Id=a.service\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMemoryCurrent=123\nResult=success\n\n" +
		"Id=b.service\nLoadState=loaded\nActiveState=inactive\nMemoryCurrent=bad\n\nId=c.service\nMemoryCurrent=[not set]\n"
	env.host.on([]string{"systemctl", "show"}, ok(output), nil)
	states, err := env.app.serviceStates([]syspath.Unit{unit("a.service"), unit("b.service"), unit("c.service")})
	if err != nil {
		t.Fatal(err)
	}
	if states["a.service"].MemoryBytes == nil || *states["a.service"].MemoryBytes != 123 || states["b.service"].MemoryBytes != nil ||
		states["b.service"].SubState != "unknown" || states["c.service"].MemoryBytes != nil {
		t.Fatalf("states %v", states)
	}
}

func TestCommandDocumentOptionalAndStrictFailures(t *testing.T) {
	for _, test := range []struct {
		name   string
		result nascommon.CommandResult
		strict string
	}{
		{"nonzero", nascommon.CommandResult{ReturnCode: 1, Stderr: "bad"}, "Operation failed"},
		{"invalid", ok("{"), "invalid JSON"},
		{"sequence", ok("[]"), "invalid data"},
		{"null", ok("null"), "invalid data"},
	} {
		env := newTestEnv(t)
		env.host.on([]string{"tool"}, test.result, nil)
		optional, err := env.app.commandDocument([]string{"tool"}, true, 0, nil)
		if err != nil || decode2(t, optional)["ok"] != false {
			t.Fatalf("%s: optional %s %v", test.name, optional, err)
		}
		_, err = env.app.commandDocument([]string{"tool"}, false, 0, nil)
		wantError(t, err, test.strict)
	}
}

func decode2(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOperationErrorRedactsSecretCommandOutput(t *testing.T) {
	env := newTestEnv(t)
	err := env.app.operationError([]string{"/run/current-system/sw/bin/nas-secrets", "show"}, nascommon.CommandResult{ReturnCode: 1, Stdout: "secret", Stderr: "secret"})
	if !strings.HasPrefix(err.Error(), "Operation failed: [secret command output redacted] (reference ") {
		t.Fatalf("error %q", err)
	}
	logs := strings.Join(env.host.logged(), "\n")
	if !strings.Contains(logs, "secret command output redacted") || strings.Contains(logs, `"secret"`) {
		t.Fatalf("log %q", logs)
	}
	err = env.app.operationError([]string{"git", "status"}, nascommon.CommandResult{ReturnCode: 3, Stderr: "denied"})
	if !strings.Contains(err.Error(), "denied") || !strings.Contains(strings.Join(env.host.logged(), "\n"), "denied") {
		t.Fatalf("the reason is missing: %v", err)
	}
}

func TestDiagnosticFallsBackToStderr(t *testing.T) {
	env := newTestEnv(t)
	var stderr strings.Builder
	env.app.Stderr = &stderr
	env.app.Cfg.DiagnosticsStderr = true
	env.app.Syslog = func(_ syslog.Priority, _ string) error { return errors.New("syslog down") }
	env.app.diagnostic(strings.Repeat("x", 2100))
	if got := strings.TrimSpace(stderr.String()); len(got) != 2000 {
		t.Fatalf("stderr length %d", len(got))
	}
	stderr.Reset()
	env.app.Cfg.DiagnosticsStderr = false
	env.app.diagnostic("quiet")
	if stderr.Len() != 0 {
		t.Fatal("stderr used without opt-in")
	}
}

func TestSetupAndUpdateStatusUseFixedCommands(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"nas-setup"}, ok(`{"status":"incomplete","firstStart":{"status":"known"}}`), nil)
	env.host.on([]string{"nas-update"}, ok(`{"ok":true}`), nil)
	setup, _ := env.app.setupStatus()
	if decode2(t, setup)["status"] != "incomplete" {
		t.Fatalf("setup %s", setup)
	}
	update, _ := env.app.updateStatus()
	if decode(t, update)["ok"] != true {
		t.Fatalf("update %s", update.raw)
	}
	if _, err := env.app.firstStartStatus(); err != nil {
		t.Fatal(err)
	}
	if len(env.host.callsFor("nas-update", "--status", "--json")) != 1 || len(env.host.callsFor("nas-setup", "status")) != 1 {
		t.Fatalf("calls %v", env.host.calls)
	}
	if len(env.host.callsFor("nas-setup", "prepare-first-start", "--config", env.app.Cfg.FirstStartConfig)) != 1 {
		t.Fatalf("prepare-first-start calls %v", env.host.calls)
	}
}

func TestPreparedStartRejectsWrongFieldTypes(t *testing.T) {
	env := newTestEnv(t)
	for _, text := range []string{`{"status":"ready","planDigest":5}`, `{"status":"ready","storage":{"devices":[5]}}`, `{"status":"ready","storage":{"devices":"x"}}`, `{"requiresDestructiveConfirmation":"yes"}`} {
		env.host.handlers = nil
		env.host.on([]string{"nas-setup"}, ok(text), nil)
		if _, err := env.app.firstStartStatus(); err == nil {
			t.Errorf("%s accepted", text)
		}
	}
}

func TestUpdateStatusSurfacesManualRecovery(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"nas-update"}, ok(`{"ok":true,"manualRecovery":{"step":"rollback"}}`), nil)
	status, _ := env.app.updateStatus()
	if decode(t, status)["manualRecovery"].(map[string]any)["step"] != "rollback" {
		t.Fatalf("status %v", status)
	}
}

func TestFirstStartJobStatusMissingAndPayload(t *testing.T) {
	env := newTestEnv(t)
	job := jobID("a")
	status, err := env.app.firstStartJobStatus(job)
	if err != nil || status.Status != "pending" || decode(t, status)["jobId"] != job.String() {
		t.Fatalf("missing job: %v %v", status, err)
	}
	if err := os.MkdirAll(env.app.Cfg.JobsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(env.app.Cfg.JobsDir, job.String()+".json")
	for text, want := range map[string]string{
		"{": "status is invalid", `{"jobId":"` + repeat("b", 24) + `"}`: "status is invalid", "[]": "status is invalid", `{"jobId":"` + job.String() + `","status":5}`: "status is invalid",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := env.app.firstStartJobStatus(job)
		wantError(t, err, want)
	}
	env.writeJob(t, job.String(), "running")
	status, err = env.app.firstStartJobStatus(job)
	if err != nil || status.Status != "running" || status.terminal() {
		t.Fatalf("status %v %v", status, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = env.app.firstStartJobStatus(job)
	wantError(t, err, "Unable to read first-start job status")
}

func TestReadOptionalText(t *testing.T) {
	dir := t.TempDir()
	if readOptionalText(filepath.Join(dir, "gone")) != nil {
		t.Fatal("missing file")
	}
	path := filepath.Join(dir, "text")
	for text, want := range map[string]string{"  ": "", " warning \n": "warning"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		got := readOptionalText(path)
		if (want == "") != (got == nil) || (got != nil && *got != want) {
			t.Fatalf("%q -> %v", text, got)
		}
	}
}
