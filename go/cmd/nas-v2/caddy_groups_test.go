package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func TestCaddyProjectRefusesRegistriesThatMissAWrittenHeader(t *testing.T) {
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	raw, err := os.ReadFile(filepath.Join(dir, "identity-headers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var registry []string
	if err := json.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}
	for _, name := range routerule.RequiredHeaders() {
		reduced, err := json.Marshal(slices.DeleteFunc(slices.Clone(registry), func(header string) bool { return header == name }))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "identity-headers.json")
		if err := os.WriteFile(path, reduced, 0o600); err != nil {
			t.Fatal(err)
		}
		projectionOutput(t, 1, routeFixture, "caddy-project", "--identity-headers", path)
	}
}

func TestCaddyRoutesWriteOnlyRegisteredIdentityHeaders(t *testing.T) {
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	rendered := projectionOutput(t, 0, routeFixture, "caddy-project", "--identity-headers", filepath.Join(dir, "identity-headers.json"))
	required := routerule.RequiredHeaders()
	written := regexp.MustCompile(`(?m)^ +request_header ((?:Remote|X-Authentik)-[A-Za-z]+) `).FindAllStringSubmatch(rendered, -1)
	if len(written) == 0 {
		t.Fatal("no identity header is written", rendered)
	}
	for _, match := range written {
		if !slices.ContainsFunc(required, func(name string) bool { return strings.EqualFold(name, match[1]) }) {
			t.Errorf("%s is written but not required in the registry", match[1])
		}
	}
	for _, line := range regexp.MustCompile(`copy_headers (.*)`).FindAllStringSubmatch(rendered, -1) {
		for _, name := range strings.Fields(line[1]) {
			if !slices.Contains(required, name) {
				t.Errorf("%s is copied but not required in the registry", name)
			}
		}
	}
}
