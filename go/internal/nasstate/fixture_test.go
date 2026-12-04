package nasstate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

type authoritySpec struct {
	Name      string  `json:"name"`
	Source    string  `json:"source"`
	Kind      string  `json:"kind"`
	Sensitive bool    `json:"sensitive"`
	Optional  bool    `json:"optional"`
	Strategy  string  `json:"restoreStrategy"`
	Owner     *string `json:"owner"`
	Group     *string `json:"group"`
	RootMode  *string `json:"rootMode"`
}

func str(value string) *string { return &value }

func pathSpec(name, source string, sensitive, optional bool, mode string) authoritySpec {
	return authoritySpec{name, source, "path", sensitive, optional, "path-policy", str("root"), str("root"), str(mode)}
}

func databaseSpec() authoritySpec {
	return authoritySpec{"authentik-database", "postgresql://authentik", "database", true, false, "database-native", nil, nil, nil}
}

func registryJSON(t testing.TB, specs ...authoritySpec) string {
	t.Helper()
	encoded, err := json.Marshal(specs)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func standardRegistry(t testing.TB, public, sensitive, missing string) string {
	return registryJSON(t,
		pathSpec("public", public, false, false, "0640"),
		pathSpec("sensitive", sensitive, true, false, "0600"),
		pathSpec("optional", missing, false, true, "0750"),
	)
}

// fixture is one isolated appliance: its own runtime, rollback and journal
// paths, a signing key, and a recording systemctl.
type fixture struct {
	t    *testing.T
	root string
	cfg  Config
	m    *Manager

	mu    sync.Mutex
	calls [][]string
	// active reports whether a unit answers is-active as running.
	active map[string]bool
	// onCommand may fail or override a command before the default handling.
	onCommand func(argv []string) (nascommon.CommandResult, bool, error)
}

func newFixture(t *testing.T, registry string) *fixture {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "signing-key")
	if err := os.WriteFile(key, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.RollbackRoot = filepath.Join(root, "rollbacks")
	cfg.RuntimeRoot = filepath.Join(root, "runtime")
	cfg.RestoreJournal = filepath.Join(root, "restore-operation.json")
	cfg.SigningKeyPath = key
	cfg.AllowUnprivileged = true
	cfg.ExportQuiesce = false
	cfg.EffectivePath = filepath.Join(root, "effective.json")
	if registry != "" {
		cfg.RegistryJSON = &registry
	}
	f := &fixture{t: t, root: root, cfg: cfg, active: map[string]bool{}}
	f.m = New(cfg)
	f.m.runner = f.run
	return f
}

func (f *fixture) run(argv []string, _ time.Duration) (nascommon.CommandResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), argv...))
	hook := f.onCommand
	f.mu.Unlock()
	if hook != nil {
		if result, handled, err := hook(argv); handled {
			return result, err
		}
	}
	if len(argv) >= 4 && argv[0] == "systemctl" && argv[1] == "is-active" {
		if f.active[argv[3]] {
			return nascommon.CommandResult{}, nil
		}
		return nascommon.CommandResult{ReturnCode: 1}, nil
	}
	return nascommon.CommandResult{}, nil
}

// systemctlCalls lists the systemctl argument vectors seen so far.
func (f *fixture) systemctlCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var calls []string
	for _, call := range f.calls {
		if call[0] == "systemctl" {
			calls = append(calls, strings.Join(call[1:], " "))
		}
	}
	return calls
}

func (f *fixture) path(name string) string { return filepath.Join(f.root, name) }

func (f *fixture) write(name, content string, mode os.FileMode) string {
	f.t.Helper()
	path := f.path(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		f.t.Fatal(err)
	}
	return path
}

func (f *fixture) read(path string) string {
	f.t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(raw)
}

func (f *fixture) export(output string, includeSensitive bool) *Manifest {
	f.t.Helper()
	manifest, err := f.m.exportBundle(output, includeSensitive, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return manifest
}

func (f *fixture) restore(bundle string, options RestoreOptions) (RestoreResult, error) {
	if options.ConfirmHost == "" {
		options.ConfirmHost = f.hostname()
	}
	return f.m.restoreBundle(bundle, options)
}

func (f *fixture) hostname() string {
	name, err := os.Hostname()
	if err != nil {
		f.t.Fatal(err)
	}
	return name
}

func (f *fixture) journal() map[string]any {
	f.t.Helper()
	var value map[string]any
	if err := json.Unmarshal([]byte(f.read(f.cfg.RestoreJournal)), &value); err != nil {
		f.t.Fatal(err)
	}
	return value
}

func mustFail(t testing.TB, err error, fragments ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error containing %q", fragments)
	}
	for _, fragment := range fragments {
		if !strings.Contains(err.Error(), fragment) {
			t.Fatalf("error %q does not contain %q", err, fragment)
		}
	}
}

func mustNotFail(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func isStateError(err error) bool {
	var state *StateError
	return errors.As(err, &state)
}

// interrupted stands in for a signal that unwinds the stack without any
// compensation running.
type interrupted struct{}

func expectInterrupt(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recovered := recover(); recovered != (interrupted{}) {
			t.Fatalf("recovered %v, want an interruption", recovered)
		}
	}()
	fn()
	t.Fatal("operation was not interrupted")
}

func an(name string) AuthorityName {
	value, err := NewAuthorityName(name)
	if err != nil {
		panic(err)
	}
	return value
}

func memberOf(name string) *MemberName {
	value, err := NewMemberName(name)
	if err != nil {
		panic(err)
	}
	return &value
}

func authorityFor(t testing.TB, spec authoritySpec) Authority {
	t.Helper()
	encoded, err := json.Marshal(spec)
	mustNotFail(t, err)
	var wire AuthoritySpec
	mustNotFail(t, decodeStrict(encoded, &wire))
	authority, err := NewAuthority(wire)
	mustNotFail(t, err)
	return authority
}

func digestOf(text string) *Digest {
	value, err := NewDigest(text)
	if err != nil {
		panic(err)
	}
	return &value
}
