package projection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func managedCaddyOptions(t *testing.T) CaddyOptions {
	t.Helper()
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	return CaddyOptions{
		Output: "/run/nas-control/caddy-managed.conf", Executable: "caddy",
		LanHost: "nas.local", Upstream: "127.0.0.1:1022", AuthentikPath: "/identity/",
		IdentityRegistry: filepath.Join(dir, "identity-headers.json"),
		ProxyPolicy:      filepath.Join(dir, "proxy-policy.caddy"),
	}
}

func TestManagedCaddyProjectionRefusesAnIncompleteIdentityRegistry(t *testing.T) {
	options := managedCaddyOptions(t)
	required := routerule.RequiredHeaders()
	raw, err := json.Marshal(required[:len(required)-1])
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "identity-headers.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	broken := options
	broken.IdentityRegistry = path
	if _, _, err := readCaddyProjectionPolicy(broken); err == nil {
		t.Error("managed apply admitted a registry that omits a required identity header")
	}
	if _, _, err := readCaddyProjectionPolicy(options); err != nil {
		t.Fatalf("managed apply refused the packaged registry: %v", err)
	}
}

func v2TestFixturePath(t *testing.T, variable, relative string) string {
	t.Helper()
	if path := os.Getenv(variable); path != "" {
		return path
	}
	path, err := filepath.Abs(filepath.Join("../../..", relative))
	if err != nil {
		t.Fatal(err)
	}
	return path
}
