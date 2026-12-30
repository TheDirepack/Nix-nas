package control

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"golang.org/x/sys/unix"
)

const (
	container   = "workload: {kind: daemon}, runtime: {type: oci, image: \"example:1\"}"
	callerFile  = "schemaVersion: 3\nservices:\n  desk: {name: Desk, " + container + ", connections: [{service: cache, interface: api}], grants: {create: [{template: tool, maxInstances: 2}], use: [{service: cache, actions: [inspect, start]}, {service: paused, actions: [inspect, start]}]}}\n"
	otherFile   = "schemaVersion: 3\nservices:\n  rival: {name: Rival, " + container + ", grants: {create: [{template: tool}]}}\n"
	toolFile    = "schemaVersion: 3\nstorageResources:\n  tool-data: {path: /tank/apps/tool/data, stateClass: authoritative, capabilities: [read, write]}\n  models: {path: /tank/models, stateClass: cache}\nservices:\n  tool:\n    name: Tool\n    enabled: false\n    " + "workload: {kind: daemon}\n    runtime: {type: oci, image: \"example:1\"}\n    resources: {memoryMaxBytes: 1000}\n    grants: {use: [{service: cache, actions: [start]}]}\n    interfaces: {api: {protocol: tcp, port: 8080}}\n    storage: [{resource: tool-data, mountPath: /data, access: write}, {resource: models, mountPath: /models}]\n"
	sharedFile  = "schemaVersion: 3\nservices:\n  cache: {name: Cache, " + container + ", interfaces: {api: {protocol: tcp, port: 6379}, admin: {protocol: tcp, port: 1}}}\n  paused: {name: Paused, enabled: false, " + container + "}\n  hidden: {name: Hidden, " + container + "}\n"
	secretValue = "secret-reason"
)

type applicationFixture struct {
	t       *testing.T
	control Control
	log     string
}

func newApplicationFixture(t *testing.T) applicationFixture {
	t.Helper()
	dir := t.TempDir()
	operations, previous := filepath.Join(dir, "operations"), oplock.OperationRoot
	if err := os.Mkdir(operations, 0o700); err != nil {
		t.Fatal(err)
	}
	oplock.OperationRoot = operations
	t.Cleanup(func() { oplock.OperationRoot = previous })
	fixture := applicationFixture{t: t, log: filepath.Join(dir, "calls")}
	schema := os.Getenv("NAS_V2_TEST_SCHEMA")
	if schema == "" {
		schema = "../../../schemas/managed-services-v3.schema.json"
	}
	fixture.control = Control{
		Options:   compiler.Options{Spec: filepath.Join(dir, "services"), Schema: schema},
		Effective: filepath.Join(dir, "effective.json"), Reconciled: filepath.Join(dir, "reconciled.json"),
		Systemctl: filepath.Join(dir, "systemctl"), journalctl: "true", ready: filepath.Join(dir, "ready"), unit: "reconcile.service",
	}
	fixture.systemctl("exit 0")
	if err := os.WriteFile(fixture.control.ready, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The directory above the applications belongs to the administrator.
	if err := os.Mkdir(filepath.Join(dir, "apps"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := desiredstate.Create(fixture.control.Options.Spec, desiredstate.Files{"desk.yaml": []byte(callerFile), "rival.yaml": []byte(otherFile),
		"tool.yaml": []byte(strings.ReplaceAll(toolFile, "/tank/", dir+"/")), "shared.yaml": []byte(sharedFile)}, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (fixture applicationFixture) systemctl(script string) {
	fixture.t.Helper()
	if err := os.WriteFile(fixture.control.Systemctl, []byte("#!/bin/sh\necho \"$*\" >>"+fixture.log+"\n"+script+"\n"), 0o700); err != nil {
		fixture.t.Fatal(err)
	}
}

func (fixture applicationFixture) ask(caller, method, path, body string, status int) string {
	fixture.t.Helper()
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(method, "/v1/applications"+path, strings.NewReader(body))
	Caller{fixture.control, caller}.Handler().ServeHTTP(recorder, request)
	if recorder.Code != status {
		fixture.t.Errorf("%s: %s %s %s = %d %s, want %d", caller, method, path, body, recorder.Code, recorder.Body, status)
	}
	return recorder.Body.String()
}

func (fixture applicationFixture) services() map[string]map[string]any {
	fixture.t.Helper()
	snapshot, err := desiredstate.Read(fixture.control.Options.Spec)
	if err != nil {
		fixture.t.Fatal(err)
	}
	document, err := snapshot.Document()
	if err != nil {
		fixture.t.Fatal(err)
	}
	raw, _ := json.Marshal(document["services"])
	var services map[string]map[string]any
	if err := json.Unmarshal(raw, &services); err != nil {
		fixture.t.Fatal(err)
	}
	return services
}

func TestAnApplicationManagesOnlyWhatItCreated(t *testing.T) {
	if testing.Short() {
		t.Skip("takes the operation lock")
	}
	fixture := newApplicationFixture(t)
	const create = `{"template":"tool","name":"one","title":"First","resources":{"memoryMaxBytes":500}}`
	made := fixture.ask("desk", "POST", "", create, 200)
	for _, part := range []string{`"id":"desk--one"`, `"owned":true`, `"host":"api.desk--one.internal"`} {
		if !strings.Contains(made, part) {
			t.Errorf("the answer has no %s: %s", part, made)
		}
	}
	copied := fixture.services()["desk--one"]
	raw, _ := json.Marshal(copied)
	if copied["grants"] != nil || copied["creator"] != "desk" || copied["enabled"] != true || copied["name"] != "First" ||
		!strings.Contains(string(raw), `"memoryMaxBytes":500`) ||
		!strings.Contains(string(raw), `"resource":"desk--one-data"`) || !strings.Contains(string(raw), `"resource":"models"`) {
		t.Errorf("the copy is %s", raw)
	}
	if file, _ := os.ReadFile(filepath.Join(fixture.control.Options.Spec, "desk--one.yaml")); !strings.Contains(string(file), "/apps/desk--one/data") {
		t.Errorf("the copy shares the data of the template: %s", file)
	}
	if info, err := os.Stat(filepath.Join(filepath.Dir(fixture.log), "apps/desk--one/data")); err != nil || !info.IsDir() {
		t.Errorf("the copy has no directory: %v", err)
	}
	fixture.ask("desk", "POST", "", create, 200) // a repeated request
	fixture.ask("rival", "POST", "", `{"template":"tool","name":"one"}`, 200)
	fixture.ask("desk", "POST", "", `{"template":"tool","name":"two"}`, 200)
	fixture.ask("desk", "POST", "", `{"template":"tool","name":"three"}`, 409)
	fixture.ask("desk", "POST", "", `{"template":"cache","name":"three"}`, 403)
	fixture.ask("desk--one", "POST", "", `{"template":"tool","name":"below"}`, 403)
	fixture.ask("hidden", "GET", "", "", 403)
	fixture.ask("absent", "GET", "", "", 403)

	fixture.ask("desk", "PATCH", "/desk--one", `{"title":"Renamed"}`, 200)
	fixture.ask("desk", "PATCH", "/desk--one", `{"resources":{"memoryMaxBytes":1001}}`, 409)
	fixture.ask("desk", "PATCH", "/desk--one", `{"resources":{"accelerators":1}}`, 409)
	fixture.ask("desk", "PATCH", "/desk--one", `{"image":"evil"}`, 400)
	fixture.ask("desk", "PATCH", "/desk--one", `{} {}`, 400)
	fixture.ask("desk", "POST", "/desk--one/stop", "", 200)
	if state := fixture.services()["desk--one"]; state["enabled"] != false || state["name"] != "Renamed" {
		t.Errorf("after the stop: %v", state)
	}
	fixture.ask("desk", "POST", "/desk--one/restart", "", 409)

	for _, id := range []string{"cache", "rival--one", "hidden", "tool", "rival", "desk", "none"} {
		status := 404
		if id == "cache" {
			status = 403
		}
		for method, action := range map[string]string{"PATCH": "", "POST": "/stop"} {
			before := fixture.services()[id]
			fixture.ask("desk", method, "/"+id+action, `{"title":"Taken"}`, status)
			if after := fixture.services()[id]; before["name"] != after["name"] || before["enabled"] != after["enabled"] {
				t.Errorf("%s was changed", id)
			}
		}
		fixture.ask("desk", "POST", "/"+id+"/restart", "", status)
	}
	if seen := fixture.ask("desk", "GET", "/cache", "", 200); !strings.Contains(seen, `"api.cache.internal"`) || strings.Contains(seen, "admin") {
		t.Errorf("the interfaces of a granted application: %s", seen)
	}
	fixture.ask("desk", "POST", "/paused/start", "", 409)
	list := fixture.ask("desk", "GET", "", "", 200)
	if !strings.Contains(list, `"instances":2`) || strings.Contains(list, "hidden") || strings.Contains(list, "rival") {
		t.Errorf("list: %s", list)
	}

	if err := os.Remove(fixture.control.ready); err != nil {
		t.Fatal(err)
	}
	fixture.ask("desk", "GET", "", "", 503)
}

func TestAFailedChangeTellsTheCallerNoReason(t *testing.T) {
	if testing.Short() {
		t.Skip("takes the operation lock")
	}
	fixture := newApplicationFixture(t)
	fixture.systemctl(`case "$*" in "start -- reconcile.service") echo ` + secretValue + ` >&2; exit 1;; esac`)
	if answer := fixture.ask("desk", "POST", "", `{"template":"tool","name":"one"}`, 500); strings.Contains(answer, secretValue) {
		t.Errorf("answer: %s", answer)
	}
	calls, _ := os.ReadFile(fixture.log)
	if !strings.Contains(string(calls), "start -- nas-v2-apply-failed.service") {
		t.Errorf("the last state does not return: %s", calls)
	}
}

func TestAnIDNamesOneCreator(t *testing.T) {
	for creator, name := range map[string]string{"a": "b--c", "b": "-c", "c": "", "d": "UP", strings.Repeat("e", 60): "xyz"} {
		if id, err := instanceID(creator, name); err == nil {
			t.Errorf("%s and %s give %s", creator, name, id)
		}
	}
	fixture := newApplicationFixture(t)
	path := filepath.Join(fixture.control.Options.Spec, "left.yaml")
	if err := os.WriteFile(path, []byte("schemaVersion: 3\nservices:\n  left: {name: Left, creator: desk--new, "+container+"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := Caller{fixture.control, "desk"}.scene()
	if err != nil || !state.claimed("desk--new") || state.claimed("desk") {
		t.Errorf("claimed: %v", err)
	}
}

func TestServeEndsWithItsUnit(t *testing.T) {
	fixture := newApplicationFixture(t)
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- Caller{fixture.control, "desk"}.Serve(ctx, listener) }()
	client := http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("unix", listener.Addr().String())
	}}}
	response, err := client.Get("http://nas/v1/applications/none")
	if err != nil || response.StatusCode != http.StatusNotFound {
		t.Fatalf("%v %v", response, err)
	}
	_ = response.Body.Close()
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestCreateRollsBackOnlyNewStorage(t *testing.T) {
	fixture := newApplicationFixture(t)
	base := filepath.Dir(fixture.log)
	spec := filepath.Join(fixture.control.Options.Spec, "tool.yaml")
	raw, err := os.ReadFile(spec)
	if err != nil {
		t.Fatal(err)
	}
	source := strings.Replace(string(raw), "  models:", "  extra: {path: "+base+"/other/tool/data, stateClass: authoritative, capabilities: [read, write]}\n  models:", 1)
	source = strings.Replace(source, "access: write}, {resource: models", "access: write}, {resource: extra, mountPath: /extra, access: write}, {resource: models", 1)
	if err := os.WriteFile(spec, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(base, "other/desk--one/data")
	if err := os.MkdirAll(filepath.Dir(blocked), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blocked, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture.ask("desk", "POST", "", `{"template":"tool","name":"one"}`, 500)
	if _, err := os.Stat(filepath.Join(base, "apps/desk--one")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("new sibling still exists: %v", err)
	}
	if got, err := os.ReadFile(blocked); err != nil || string(got) != "existing" {
		t.Errorf("existing data changed: %q, %v", got, err)
	}
	if fixture.services()["desk--one"] != nil {
		t.Fatal("an application with partial storage was published")
	}
}

func TestApplicationMutationsReturnWhenOperationIsRunning(t *testing.T) {
	fixture := newApplicationFixture(t)
	lock, err := os.OpenFile(filepath.Join(oplock.OperationRoot, oplock.LockPathName), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	fixture.ask("desk", "POST", "", `{"template":"tool","name":"one"}`, http.StatusTooManyRequests)
	if fixture.services()["desk--one"] != nil {
		t.Fatal("a change ran while another operation held the lock")
	}
}

func TestApplicationStorageCleanupReportsPublicationState(t *testing.T) {
	failed := errors.New("creation failed")
	cleanup := errors.New("cleanup failed")
	uncertain := editor.UncertainError{Err: failed}
	for _, tc := range []struct {
		name                string
		keep, committed     bool
		saveErr, cleanupErr error
	}{
		{"success", true, false, nil, nil},
		{"rollback failed", false, false, failed, cleanup},
		{"storage committed", true, true, nil, cleanup},
		{"publication uncertain", true, false, uncertain, cleanup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []int
			finish := func(i int) func(bool) error {
				return func(rollback bool) error {
					calls = append(calls, i)
					if rollback == tc.keep {
						t.Errorf("rollback = %v", rollback)
					}
					if i == 2 {
						return tc.cleanupErr
					}
					return nil
				}
			}
			err := finishInstanceStorage([]func(bool) error{finish(1), finish(2)}, "desk--one", tc.keep, tc.saveErr)
			if len(calls) != 2 || calls[0] != 2 || calls[1] != 1 {
				t.Fatalf("cleanup order %v", calls)
			}
			if outcome.IsCommitted(err) != tc.committed || tc.saveErr != nil && !errors.Is(err, failed) ||
				tc.cleanupErr != nil && !errors.Is(err, tc.cleanupErr) ||
				tc.saveErr == nil && tc.cleanupErr == nil && err != nil {
				t.Fatalf("cleanup: %v", err)
			}
			if tc.name == "publication uncertain" && !errors.As(err, new(editor.UncertainError)) {
				t.Fatalf("uncertain publication lost: %v", err)
			}
		})
	}
}

func TestApplicationMutationRefusesAnotherLocalRequest(t *testing.T) {
	fixture := newApplicationFixture(t)
	applicationMutation.Lock()
	defer applicationMutation.Unlock()
	fixture.ask("desk", "POST", "", `{"template":"tool","name":"one"}`, http.StatusTooManyRequests)
}

func TestApplicationAPILimitsRequestsAndEndsWhenIdle(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	started := make(chan struct{}, maxRequests)
	done := make(chan error, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	})
	go func() { done <- serveApplicationAPI(ctx, listener, handler, time.Second) }()
	url := "http://" + listener.Addr().String()
	client := http.Client{Timeout: 5 * time.Second}
	results := make(chan int, maxRequests)
	fetch := func() int {
		response, err := client.Get(url)
		if err != nil {
			return 0
		}
		_ = response.Body.Close()
		return response.StatusCode
	}
	for range maxRequests {
		go func() { results <- fetch() }()
	}
	for range maxRequests {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("could not fill request slots")
		}
	}
	if got := fetch(); got != http.StatusTooManyRequests {
		t.Errorf("overloaded status = %d", got)
	}
	close(release)
	for range maxRequests {
		if got := <-results; got != http.StatusNoContent {
			t.Errorf("admitted status = %d", got)
		}
	}
	select {
	case err := <-done:
		if err != nil || ctx.Err() != nil {
			t.Fatalf("idle expiry: %v, %v", err, ctx.Err())
		}
	case <-ctx.Done():
		t.Fatal("idle server did not stop")
	}
}
