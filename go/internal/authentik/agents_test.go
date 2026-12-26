package authentik

import (
	"path/filepath"
	"strings"
	"testing"
)

const agentSettings = `{"schemaVersion": 1, "agents": {
  "helper": {"title": "Helper", "enabled": true, "redirects": ["http://localhost:8765/callback"], "mode": "read", "tools": [], "applications": [], "users": [], "approval": [], "changesPerHour": 0, "callsPerMinute": 10, "from": 0, "to": 0, "tokenMinutes": 10},
  "old": {"title": "Old", "enabled": false, "redirects": ["https://old.example.test/cb"], "mode": "read", "tools": [], "applications": [], "users": [], "approval": [], "changesPerHour": 0, "callsPerMinute": 10, "from": 0, "to": 0, "tokenMinutes": 10}
}}`

func TestAgentGetsAClientForAdministratorsOnly(t *testing.T) {
	effective, blueprint, manifest, staged := blueprintFixture(t)
	root := filepath.Dir(effective)
	settings, secrets := filepath.Join(root, "agents.json"), filepath.Join(root, "import.env")
	writeBlueprintSource(t, effective, emptyBlueprintEffectiveSource())
	writeBlueprintSource(t, settings, agentSettings)
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", "", secrets, settings); err != nil {
		t.Fatal(err)
	}
	text, _ := readBlueprintFile(t, blueprint)
	for _, want := range []string{
		`client_id: "nas-mcp-helper"`, "client_type: public\n", `"nas_agent": "helper"`, "access_token_validity: minutes=10\n",
		`url: "http://localhost:8765/callback"`, "policy_engine_mode: all\n", `group: !Find [authentik_core.group, [name, "nas_admin"]]`,
		"name: nas-mcp-pkce\n", "default-provider-authorization-explicit-consent",
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("the blueprint does not contain %q once", want)
		}
	}
	if strings.Contains(text, "nas-mcp-old") || strings.Contains(text, "client_secret") {
		t.Error("the blueprint has a disabled agent or a secret")
	}

	// Without the agent, everything of its client goes.
	if err := Commit(staged, manifest); err != nil {
		t.Fatal(err)
	}
	if err := Generate(effective, blueprint, manifest, staged, "nas.example.test", "", secrets, ""); err != nil {
		t.Fatal(err)
	}
	if text, _ = readBlueprintFile(t, blueprint); strings.Count(text, "state: absent") != 3 || strings.Contains(text, "state: present") {
		t.Errorf("the client of the removed agent stays:\n%s", text)
	}
}
