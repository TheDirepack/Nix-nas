package cockpitapi

import (
	"encoding/json"
	"errors"
	"log/syslog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

type call struct {
	argv []string
	opts nascommon.RunOptions
}

// fakeHost scripts command results by argv prefix and records every call.
type fakeHost struct {
	mu       sync.Mutex
	calls    []call
	handlers []func(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error, bool)
	logs     []string
}

func (f *fakeHost) run(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, call{append([]string(nil), argv...), opts})
	handlers := append([]func([]string, nascommon.RunOptions) (nascommon.CommandResult, error, bool)(nil), f.handlers...)
	f.mu.Unlock()
	for i := len(handlers) - 1; i >= 0; i-- {
		if result, err, ok := handlers[i](argv, opts); ok {
			return result, err
		}
	}
	return nascommon.CommandResult{}, errors.New("unexpected command: " + strings.Join(argv, " "))
}

func (f *fakeHost) on(prefix []string, result nascommon.CommandResult, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handlers = append(f.handlers, func(argv []string, _ nascommon.RunOptions) (nascommon.CommandResult, error, bool) {
		if len(argv) < len(prefix) {
			return nascommon.CommandResult{}, nil, false
		}
		for i, part := range prefix {
			if argv[i] != part {
				return nascommon.CommandResult{}, nil, false
			}
		}
		return result, err, true
	})
}

func (f *fakeHost) callsFor(prefix ...string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if len(c.argv) >= len(prefix) && strings.Join(c.argv[:len(prefix)], "\x00") == strings.Join(prefix, "\x00") {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeHost) logged() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.logs...)
}

func ok(stdout string) nascommon.CommandResult { return nascommon.CommandResult{Stdout: stdout} }

type testEnv struct {
	app  *App
	host *fakeHost
	root string
	now  float64
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	root := t.TempDir()
	env := &testEnv{host: &fakeHost{}, root: root, now: 1000}
	app := New(Config{
		ZFSPool: "tank", ZFSDataset: "tank/nas", ZFSRoot: "/tank",
		ConfigDir:            filepath.Join(root, "config"),
		PortalModel:          filepath.Join(root, "portal.json"),
		FirstRunConfig:       filepath.Join(root, "first-run.json"),
		IdentityURL:          "/identity/if/user/",
		SetupBin:             "nas-setup",
		V2Bin:                "nas-v2",
		V2Authority:          "/var/lib/nas-control/services.yaml",
		UpdateManualRecovery: filepath.Join(root, "manual-recovery.json"),
		SetupState:           filepath.Join(root, "state.json"),
		SetupActiveJob:       filepath.Join(root, "run", "active-job.json"),
		CapabilityDir:        filepath.Join(root, "run", "capabilities"),
		CaddyUser:            "root", CaddyGroup: "root",
		JobsDir:     filepath.Join(root, "jobs"),
		RequestRoot: filepath.Join(root, "request"),
		ReadyPath:   filepath.Join(root, "ready"), TokenWarningPath: filepath.Join(root, "warning"),
		MaxConnections: 8, SocketTimeout: 5 * time.Second,
	})
	env.app = app
	if err := os.MkdirAll(app.Cfg.ConfigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	app.Runner = env.host.run
	app.Syslog = func(_ syslog.Priority, message string) error {
		env.host.mu.Lock()
		env.host.logs = append(env.host.logs, message)
		env.host.mu.Unlock()
		return nil
	}
	app.Now = func() float64 { return env.now }
	app.OperationState = func() (oplock.State, error) {
		return oplock.State{BusyClasses: []string{}, Active: []oplock.ActiveInfo{}}, nil
	}
	app.ReserveOperation = func(action string, classes []string) (oplock.OperationReservation, error) {
		return oplock.OperationReservation{Action: action, Classes: classes, Token: strings.Repeat("r", 32)}, nil
	}
	app.CancelReservation = func(string) error { return nil }
	app.WithOperation = func(_ string, _ []string, fn func(oplock.ActiveOperation) error) error {
		return fn(oplock.ActiveOperation{CoordinationToken: "coord-token"})
	}
	app.Hostname = func() (string, error) { return "nas-host", nil }
	app.BackupStatus = func() (json.RawMessage, error) { return json.RawMessage(`{"ok":true}`), nil }
	return env
}

func jobRow(id, unit string) map[string]any {
	return map[string]any{
		"id": id, "managed": true, "effective": true, "available": true, "runtimeAvailable": true,
		"verified": true, "workloadKind": "job",
		"units": []any{map[string]any{"unit": unit, "role": "owner"}},
	}
}

func mustJSON(t testing.TB, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (e *testEnv) managed(rows ...map[string]any) {
	services := make([]any, 0, len(rows))
	for _, row := range rows {
		services = append(services, row)
	}
	data, _ := json.Marshal(map[string]any{"services": services})
	e.host.on([]string{"nas-managed-services-control", "status"}, ok(string(data)), nil)
}

func (e *testEnv) writeJob(t *testing.T, jobID, status string) {
	t.Helper()
	if err := os.MkdirAll(e.app.Cfg.JobsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	text := mustJSON(t, map[string]any{"jobId": jobID, "status": status})
	if err := os.WriteFile(filepath.Join(e.app.Cfg.JobsDir, jobID+".json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func repeat(c string, n int) string { return strings.Repeat(c, n) }

func wantError(t *testing.T, err error, contains string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), contains) {
		t.Fatalf("error %v, want it to contain %q", err, contains)
	}
}

func jobID(c string) JobID {
	id, err := NewJobID(strings.Repeat(c, 24))
	if err != nil {
		panic(err)
	}
	return id
}

func digest(c string) PlanDigest {
	d, err := NewPlanDigest(strings.Repeat(c, 64))
	if err != nil {
		panic(err)
	}
	return d
}

func decode(t testing.TB, value any) map[string]any {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("%s: %v", data, err)
	}
	return out
}
