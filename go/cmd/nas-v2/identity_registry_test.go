package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func managedCaddyOptions(t *testing.T) caddyApplyOptions {
	t.Helper()
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	return caddyApplyOptions{
		output: "/run/nas-control/caddy-managed.conf", executable: "caddy",
		lanHost: "nas.local", upstream: "127.0.0.1:1022", authentikPath: "/identity/",
		identityRegistry: filepath.Join(dir, "identity-headers.json"),
		probePolicy:      filepath.Join(dir, "proxy-probes.caddy"),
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
	broken.identityRegistry = path
	if _, _, err := readCaddyProjectionPolicy(broken); err == nil {
		t.Error("managed apply admitted a registry that omits a required identity header")
	}
	if _, _, err := readCaddyProjectionPolicy(options); err != nil {
		t.Fatalf("managed apply refused the packaged registry: %v", err)
	}
}
