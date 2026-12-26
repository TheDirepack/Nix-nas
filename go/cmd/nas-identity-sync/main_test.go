package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/identity"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

const outpostKey = "outpost-key-0123456789"

// TestMain lets the tests run this binary as the command, because tokens are
// only ever written to the real stdout.
func TestMain(m *testing.M) {
	if os.Getenv("NAS_TEST_RUN_COMMAND") == "1" {
		main()
	}
	os.Exit(m.Run())
}

func command(t *testing.T, env []string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, diagnostics bytes.Buffer
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(append(os.Environ(), "NAS_TEST_RUN_COMMAND=1"), env...)
	cmd.Stdout, cmd.Stderr = &out, &diagnostics
	err = cmd.Run()
	return out.String(), diagnostics.String(), err
}

func TestRuntimeTokensAreHandedOverAsTwoLines(t *testing.T) {
	var key string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/identity/api/v3/")
		switch {
		case path == "core/users/":
			fmt.Fprint(w, `{"results": [{"pk": 5, "username": "nas-automation", "type": "service_account", "is_active": true}], "pagination": {"next": 0}}`)
		case path == "rbac/roles/":
			fmt.Fprint(w, `{"results": [{"pk": "role", "name": "NAS automation"}], "pagination": {"next": 0}}`)
		case path == "outposts/instances/":
			fmt.Fprint(w, `{"results": [{"pk": "outpost", "managed": "goauthentik.io/outposts/embedded", "providers": [], "config": {}}], "pagination": {"next": 0}}`)
		case path == "core/tokens/":
			fmt.Fprint(w, `{"results": [{"identifier": "nas-automation-api", "intent": "api", "user": 5}], "pagination": {"next": 0}}`)
		case strings.HasSuffix(path, "/view_key/"):
			fmt.Fprintf(w, `{"key": %q}`, outpostKey)
		case strings.HasSuffix(path, "/set_key/"):
			var body bytes.Buffer
			_, _ = body.ReadFrom(r.Body)
			key = body.String()
		case strings.HasSuffix(path, "/add_user/"):
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	token := filepath.Join(dir, "bootstrap-token")
	if err := os.WriteFile(token, []byte("bootstrap-token-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Nix builds may not set the setgid bit that creating this directory needs.
	operations := filepath.Join(dir, "operations")
	if err := os.Mkdir(operations, 0o700); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := command(t, []string{"NAS_AUTHENTIK_URL=" + server.URL + "/identity", "NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE=" + token,
		"NAS_OPERATION_ROOT=" + operations, "NAS_STATE_ALLOW_UNPRIVILEGED=1", "http_proxy=http://127.0.0.1:1"}, "bootstrap-runtime-token")
	if err != nil {
		t.Fatalf("%v: %s", err, stderr)
	}
	lines := strings.Split(stdout, "\n")
	if len(lines) != 3 || lines[1] != outpostKey || lines[2] != "" || key != `{"key":"`+lines[0]+`"}` {
		t.Fatalf("stdout = %q, key request = %q", stdout, key)
	}
}

func TestEachCommandUsesTheTokenOfItsAuthority(t *testing.T) {
	dir := t.TempDir()
	operations := filepath.Join(dir, "operations")
	if err := os.Mkdir(operations, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE", filepath.Join(dir, "bootstrap"))
	t.Setenv("NAS_AUTHENTIK_TOKEN_FILE", filepath.Join(dir, "runtime"))
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "1")
	previous := oplock.OperationRoot
	oplock.OperationRoot = operations
	t.Cleanup(func() { oplock.OperationRoot = previous })
	for authority, commands := range map[string][][]string{
		"bootstrap": {{"bootstrap"}, {"bootstrap-runtime-token"}, {"retire-bootstrap", "alice"}, {"retire-setup-application"}},
		"runtime":   {{"apply-accounts", "-"}, {"export-account", "alice"}, {"verify-token"}, {"admin-events"}, {"status"}, {"capabilities"}, {"sync-syncthing"}},
	} {
		for _, args := range commands {
			var stdout, stderr bytes.Buffer
			code := run(args, strings.NewReader(""), &stdout, &stderr)
			if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "token is missing: "+filepath.Join(dir, authority)) {
				t.Errorf("%v without the %s token: %d, stdout %q, stderr %q", args, authority, code, stdout.String(), stderr.String())
			}
		}
	}
}

func TestSyncthingKeyReader(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the reader refuses to run as root")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "apikey"), []byte("syncthing-0123456789ab\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if stdout, stderr, err := command(t, nil, identity.ReadKeySubcommand, dir); err != nil || stdout != "syncthing-0123456789ab\n" {
		t.Fatalf("stdout %q, stderr %q, %v", stdout, stderr, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "apikey"), []byte("root:secret:0:0\nx"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{dir, "relative", filepath.Join(dir, "missing")} {
		if stdout, _, err := command(t, nil, identity.ReadKeySubcommand, target); err == nil || stdout != "" {
			t.Errorf("%s printed %q, %v", target, stdout, err)
		}
	}
}
