package nassetup

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

type recordedCall struct {
	argv  []string
	opts  RunOpts
	input string
}

func (c recordedCall) line() string { return strings.Join(c.argv, " ") }

// fakeRunner records every command and answers through handler.
type fakeRunner struct {
	calls   []recordedCall
	handler func(argv []string, opts RunOpts, input string) (Completed, error)
}

// payloadText reads what a child would receive on stdin.
func payloadText(payload secret.Payload) string {
	writer, reader, err := secret.NewStdinPipe()
	if err != nil {
		panic(err)
	}
	go func() { _ = payload.Feed(writer) }()
	data, _ := io.ReadAll(reader)
	_ = reader.Close()
	return string(data)
}

func (f *fakeRunner) Exec(argv []string, opts RunOpts) (Completed, error) {
	var input string
	if opts.Input != nil {
		input = payloadText(*opts.Input)
	}
	f.calls = append(f.calls, recordedCall{append([]string(nil), argv...), opts, input})
	if f.handler != nil {
		return f.handler(argv, opts, input)
	}
	return Completed{}, nil
}

func (f *fakeRunner) lines() []string {
	out := make([]string, len(f.calls))
	for i, call := range f.calls {
		out[i] = call.line()
	}
	return out
}

func (f *fakeRunner) find(prefix ...string) *recordedCall {
	for i := range f.calls {
		if hasPrefix(f.calls[i].argv, prefix) {
			return &f.calls[i]
		}
	}
	return nil
}

func hasPrefix(argv, prefix []string) bool {
	if len(argv) < len(prefix) {
		return false
	}
	for i, word := range prefix {
		if argv[i] != word {
			return false
		}
	}
	return true
}

func index(lines []string, needle string) int {
	for i, line := range lines {
		if strings.Contains(line, needle) {
			return i
		}
	}
	return -1
}

var (
	testPool    = mustPool("tank")
	testDataset = mustDataset("tank/nas", testPool)
)

func mustPool(name string) PoolName {
	pool, err := NewPoolName(name)
	if err != nil {
		panic(err)
	}
	return pool
}

func mustDataset(name string, pool PoolName) DatasetName {
	dataset, err := NewDatasetName(name, pool)
	if err != nil {
		panic(err)
	}
	return dataset
}

func mustUser(t testing.TB, name string) Username {
	t.Helper()
	user, err := NewUsername(name)
	if err != nil {
		t.Fatal(err)
	}
	return user
}

// recordingFS records privileged filesystem changes as pseudo-commands so
// tests can order them against real commands.
type recordingFS struct{ runner *fakeRunner }

func (r recordingFS) record(argv ...string) error {
	result, err := r.runner.Exec(argv, RunOpts{})
	if err == nil && result.ReturnCode != 0 {
		err = setupErrorf("%s", result.Stderr)
	}
	return err
}

func (r recordingFS) MkdirOwned(path, owner, group string, mode uint32) error {
	return r.record("fs-mkdir", strconv.FormatUint(uint64(mode), 8), owner+":"+group, path)
}

func (r recordingFS) Chown(path, owner, group string) error {
	return r.record("fs-chown", owner+":"+group, path)
}

func (r recordingFS) ClearDir(path string) error { return r.record("fs-clear", path) }

const testToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// newTestSetup is a root-run Setup rooted in a temporary directory with a
// recording runner and no host access.
func newTestSetup(t *testing.T) (*Setup, *fakeRunner, string) {
	t.Helper()
	root := t.TempDir()
	runner := &fakeRunner{}
	cfg := Config{
		AdminStatePath:         filepath.Join(root, "local-administrator.json"),
		ControlPlaneRoot:       filepath.Join(root, "control-plane"),
		KeepassDatabase:        filepath.Join(root, "control-plane/nas-secrets/NAS.kdbx"),
		StorageBackend:         storageplanrule.ZFS,
		StoragePool:            testPool,
		StorageVolume:          testDataset,
		Algorithm:              algorithms[0],
		StorageChoicePath:      filepath.Join(root, "storage", "choice.env"),
		StorageRecordPath:      filepath.Join(root, "storage", "layout.json"),
		StorageRoot:            filepath.Join(root, "tank"),
		ShareRoot:              filepath.Join(root, "tank/shares"),
		StatePath:              filepath.Join(root, "setup/state.json"),
		JournalPath:            filepath.Join(root, "setup/first-start-journal.json"),
		FirstStartStatusPath:   filepath.Join(root, "first-start/status.json"),
		ManagedServicesControl: "nas-managed-services-control",
		ManagedServicesDesired: filepath.Join(root, "control/services.yaml"),
		JobRetainCount:         20,
		JobRetainSeconds:       7 * 24 * 60 * 60,
		CommandTimeout:         900 * time.Second,
		CommandMaxOutput:       256 * 1024,
		StorageBin:             "nas-setup-storage",
		SysBlockRoot:           filepath.Join(root, "sys/dev/block"),
		FirstLoginIssue:        "/run/first-login.issue",
	}
	if err := os.MkdirAll(filepath.Dir(cfg.StatePath), 0o700); err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	s := &Setup{
		Cfg:      cfg,
		Runner:   runner,
		Euid:     func() int { return 0 },
		Username: func() string { return "root" },
		LookupUser: func(name string) (UserInfo, error) {
			return UserInfo{Name: name, UID: 1002, GID: 100, Home: filepath.Join(cfg.LocalHomeRoot(), name)}, nil
		},
		GroupExists:       func(string) (bool, error) { return false, nil },
		Now:               func() time.Time { return time.Unix(1_700_000_000, 0) },
		Sleep:             func(time.Duration) {},
		Dial:              func(string, time.Duration) error { return nil },
		Stat:              func(string) (FileStat, error) { return FileStat{}, os.ErrNotExist },
		Stdin:             strings.NewReader(""),
		Stderr:            &stderr,
		Prompt:            func(string) (secret.Secret, error) { return secret.Secret{}, os.ErrInvalid },
		ReadFile:          os.ReadFile,
		Acquire:           func(_ string, _ []string, _ bool, fn func() error) error { return fn() },
		CoordinationToken: func() (string, error) { return testToken, nil },
		FS:                recordingFS{runner},
	}
	s.RunFirstStart = s.FirstStart
	return s, runner, root
}

func writeJSON(t *testing.T, path string, value any) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func mustErr(t *testing.T, err error, fragment string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error containing %q", fragment)
	}
	if !strings.Contains(err.Error(), fragment) {
		t.Fatalf("error %q does not contain %q", err, fragment)
	}
}

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func keepassPassword(t *testing.T, value string) secret.KeePassPassword {
	t.Helper()
	pw, err := secret.NewKeePassPassword(secret.FromBytes([]byte(value)))
	mustOK(t, err)
	return pw
}

func newSecret(value string) secret.Secret { return secret.FromBytes([]byte(value)) }

var _ = oplock.CoordinationTokenEnv

func secretOutput(stdout string) Completed {
	return Completed{Secret: secret.FromBytes([]byte(stdout))}
}
func ok(stdout string) Completed             { return Completed{Stdout: stdout} }
func exit(code int, stderr string) Completed { return Completed{ReturnCode: code, Stderr: stderr} }

// journalFixture is the typed view of a first-start journal at one step.
func journalFixture(status, step string, extra ...func(map[string]any)) *journalView {
	return viewJournal(journalDocument(status, step, extra...))
}

func journalDocument(status, step string, extra ...func(map[string]any)) map[string]any {
	document := map[string]any{
		"schemaVersion": 1, "workflow": Workflow, "fingerprint": strings.Repeat("f", 64),
		"status": status, "currentStep": step, "updatedAt": 1700000000,
		"steps": map[string]any{step: map[string]any{"status": "failed", "error": "SECRET-BEARING STEP DETAIL"}},
	}
	if step == "" {
		document["currentStep"] = nil
		document["steps"] = map[string]any{}
	} else {
		// A run records its verifier before its first step.
		document["passwordVerifier"] = map[string]any{"salt": "x"}
	}
	for _, change := range extra {
		change(document)
	}
	return document
}

func (f *fakeRunner) findLine(fragment string) *recordedCall {
	for i := range f.calls {
		if strings.Contains(f.calls[i].line(), fragment) {
			return &f.calls[i]
		}
	}
	return nil
}
