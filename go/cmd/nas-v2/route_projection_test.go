package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/systemd"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func projectionOutput(t *testing.T, status int, input string, args ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	got := run(t.Context(), "nas-v2", args, strings.NewReader(input), &out, &diag)
	if got != status || (status != 0 && (diag.Len() == 0 || out.Len() != 0)) {
		t.Fatalf("%v returned %d, want %d, stdout %q, stderr %q", args, got, status, &out, &diag)
	}
	if status != 0 {
		return diag.String()
	}
	return out.String()
}

const routeFixture = `{
 "schemaVersion":3,"services":{"demo":{"enabled":true,"name":"Demo","runtime":{"type":"systemd","unit":"demo.service"}},"off":{"enabled":false}},
 "derived":{"routes":[
 {"service":"demo","route":"web","authMode":"identity","requiredCapability":"application.demo.access",
 "networks":["lan"],"exposure":{"type":"path","paths":["/demo","/demo/admin/"]},"target":{"type":"https","host":"::1","port":8443},
 "proxy":{"requestHeaders":{"X-Origin":"{http.request.host}"},"responseHeaders":{"X-Frame-Options":"DENY"},
 "requireHeaders":{"X-Test":"yes"},"removeRequestHeaders":["X-Untrusted"],"trustedIdentityHeaders":["Remote-User"],"stripPrefix":"/demo"},
 "portal":{"visible":true,"order":2}},
 {"service":"demo","route":"ui","authMode":"upstream",
 "networks":["lan"],"exposure":{"type":"hostname","hostnames":["ui.example.test"],"path":"/"},"target":{"type":"unix-http","socket":"/run/demo.sock"},
 "portal":{"visible":true,"order":1,"title":"UI"}},
 {"service":"off","route":"unused","portal":{"visible":true}}
 ]}}`

func TestRouteProjections(t *testing.T) {
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	args := []string{"caddy-project", "--identity-headers", filepath.Join(dir, "identity-headers.json")}
	rendered := projectionOutput(t, 0, routeFixture, args...)
	for _, part := range []string{`path "/demo/admin/" "/demo/admin" "/demo/admin/*"`, "request_header -Remote-User", "forward_auth 127.0.0.1:1022", "not header_regexp X-Authentik-Groups", "reverse_proxy [::1]:8443", "transport http", "https://ui.example.test", "reverse_proxy unix//run/demo.sock", "request_header -X-Untrusted", `header_down X-Frame-Options "DENY"`, `not header X-Test "yes"`} {
		if !strings.Contains(rendered, part) {
			t.Errorf("missing %q in %s", part, rendered)
		}
	}
	if strings.Index(rendered, `path "/demo/admin/"`) >= strings.Index(rendered, `path "/demo"`) || strings.Index(rendered, "request_header -Remote-User") >= strings.Index(rendered, "forward_auth") || strings.Contains(rendered, "unused") {
		t.Fatal(rendered)
	}
	for before, after := range map[string]string{"{http.request.host}": "{env.SECRET}", "X-Origin": "remote-user", "/run/demo.sock": "/run/../demo.sock", `"authMode":"upstream"`: `"authMode":"identity","requiredCapability":"application.demo.access"`, "ui.example.test": "NAS.local", "/demo/admin/": "/Outpost.goauthentik.io/auth", "application.demo.access": "application.other.access", `"stripPrefix":"/demo"`: `"stripPrefix":"/{file.foo}"`, `"trustedIdentityHeaders":["Remote-User"]`: `"addPrefix":"/a?b"`} {
		t.Run(before, func(t *testing.T) { projectionOutput(t, 1, strings.Replace(routeFixture, before, after, 1), args...) })
	}
	for _, header := range []string{"X-Real-IP", "X_Real_IP", "X-Rewrite-Url", "X_Rewrite_Url"} {
		projectionOutput(t, 1, strings.Replace(routeFixture, "X-Origin", header, 1), args...)
	}

	for _, socket := range []string{"/run/caddy/admin.sock", "/run/nas-mcp.sock", "/run/nas-setup-api/control.sock"} {
		projectionOutput(t, 1, strings.Replace(routeFixture, "/run/demo.sock", socket, 1), args...)
	}
	projectionOutput(t, 1, strings.Replace(routeFixture, `"type":"systemd"`, `"type":"oci"`, 1), args...)

	var portal projection.PortalProjection
	raw := projectionOutput(t, 0, routeFixture, "portal-project")
	if err := json.Unmarshal([]byte(raw), &portal); err != nil || len(portal.Entries) != 2 || portal.Entries[0].URL != "https://ui.example.test/" || portal.Entries[1].URL != "/demo" || !slices.Equal(portal.Entries[1].Access.Groups, []string{"application.demo.access", "nas_admin"}) {
		t.Fatal(raw, err)
	}
	for before, after := range map[string]string{`"order":2`: `"order":2.5`, `"/demo"`: `"//evil.test"`, "application.demo.access": ""} {
		projectionOutput(t, 1, strings.Replace(routeFixture, before, after, 1), "portal-project")
	}
}

func TestUnicodeChildMatcherPrecedesPublicParent(t *testing.T) {
	const packet = `{"schemaVersion":3,"services":{"demo":{"enabled":true}},"derived":{"routes":[
{"service":"demo","route":"public","authMode":"public","networks":["lan"],"exposure":{"type":"path","paths":["/demo"]},"target":{"type":"http","host":"127.0.0.1","port":8080}},
{"service":"demo","route":"staff","authMode":"identity","requiredCapability":"application.demo.access","networks":["lan"],"exposure":{"type":"path","paths":["/demo/café"]},"target":{"type":"http","host":"127.0.0.1","port":8081}}]}}`
	dir := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	output := projectionOutput(t, 0, packet, "caddy-project",
		"--identity-headers", filepath.Join(dir, "identity-headers.json"))
	child := strings.Index(output, `path "/demo/café" "/demo/café/*"`)
	parent := strings.Index(output, `path "/demo" "/demo/*"`)
	if child < 0 || parent <= child || !strings.Contains(output[child:parent], "forward_auth") {
		t.Fatalf("the protected Unicode matcher must precede the public parent:\n%s", output)
	}
}

func TestActivationProjectionCLI(t *testing.T) {
	const packet = `{"owner":"demo.service","service":"demo","idleSeconds":60,"hasReadiness":true,"routeIDs":{"web":{}},"derivedRoutes":[{"service":"demo","route":"web","authMode":"identity","target":{"type":"http","host":"127.0.0.1","port":8080}}]}`
	args := []string{"activation-project", "--systemctl", "/usr/bin/systemctl"}
	var units []systemd.ActivationUnits
	raw := projectionOutput(t, 0, packet, args...)
	if err := json.Unmarshal([]byte(raw), &units); err != nil || len(units) != 1 || !strings.Contains(units[0].Socket, "ListenStream=/run/nas-control/activate/demo-web.sock") || !strings.Contains(units[0].Proxy, "Requires=demo.service nas-v2-activate-demo-web.socket nas-v2-ready-demo.service") || !strings.Contains(units[0].Proxy, "--exit-idle-time=60s") {
		t.Fatal(raw, err)
	}
	for before, after := range map[string]string{"demo.service": "-bad.service", "identity": "upstream", "60": "0", `"web":{}`: `"missing":{}`} {
		projectionOutput(t, 1, strings.Replace(packet, before, after, 1), args...)
	}
}

func TestApplyBudgetSnapshotCLI(t *testing.T) {
	const document = `{"services":{"web":{"dependencies":[{"service":"db","condition":"ready"}]},"db":{"readiness":{"timeoutSeconds":20}}}}`
	root := t.TempDir()
	desired, state := filepath.Join(root, "services.yaml"), filepath.Join(root, "state.json")
	if err := os.WriteFile(desired, []byte(document), 0600); err != nil {
		t.Fatal(err)
	}
	var budget unitplan.Budget
	raw := projectionOutput(t, 0, "", "apply-budget", "--desired", desired, "--state", state)
	if err := json.Unmarshal([]byte(raw), &budget); err != nil || budget.DesiredSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(document))) || budget.CommandSeconds != 420 || budget.TransactionSeconds != 2070 {
		t.Fatal(raw, err)
	}
	packet := `{"document":` + document + `,"previous":{"ownedUnits":["old.service"],"activationTimeoutSeconds":500}}`
	raw = projectionOutput(t, 0, packet, "apply-budget", "--document-stdin")
	var next unitplan.Budget
	if err := json.Unmarshal([]byte(raw), &next); err != nil || next.CommandSeconds != 500 || next.TransactionSeconds != budget.TransactionSeconds+680 || next.DesiredSHA256 != "" {
		t.Fatal(raw, err)
	}
	projectionOutput(t, 1, strings.Replace(packet, "500", "-1", 1), "apply-budget", "--document-stdin")
	projectionOutput(t, 1, strings.Replace(packet, "20", "3601", 1), "apply-budget", "--document-stdin")
}

func TestCompiledExamplesShareActivationAndNetworkTargets(t *testing.T) {
	schema := v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json")
	examples := v2TestFixturePath(t, "NAS_V2_TEST_EXAMPLES", "spec/managed-services/examples")
	policy := v2TestFixturePath(t, "NAS_V2_TEST_POLICY_DIR", "services/nas_policy")
	effective := projectionOutput(t, 0, "", "effective", "--spec", examples, "--schema", schema, "--no-platform")
	root := t.TempDir()
	raw := projectionOutput(t, 0, effective, "systemd-project", "--output-dir", root,
		"--systemctl", "/usr/bin/systemctl", "--runner", "/usr/bin/nas-v2")
	var system projection.Systemd
	if err := json.Unmarshal([]byte(raw), &system); err != nil {
		t.Fatal(err)
	}
	want := []string{"example.service", "nas-v2-activate-web-main.socket", "nas-v2-reader.service", "nas-v2-timer-nightly-job-0.timer"}
	if !slices.Equal(system.Manifest.StartUnits, want) {
		t.Fatalf("unexpected boot units %v", system.Manifest.StartUnits)
	}
	socket := string(system.Files[filepath.Join(root, "units", want[1])])
	caddy := projectionOutput(t, 0, effective, "caddy-project", "--identity-headers", filepath.Join(policy, "identity-headers.json"))
	const path = "/run/nas-control/activate/web-main.sock"
	if !strings.Contains(socket, "ListenStream="+path+"\n") || !strings.Contains(caddy, "reverse_proxy unix/"+path+" {") {
		t.Fatalf("activation socket and Caddy disagree:\n%s\n%s", socket, caddy)
	}
	var networks []podman.NetworkUnit
	raw = projectionOutput(t, 0, effective, "podman-networks")
	if err := json.Unmarshal([]byte(raw), &networks); err != nil {
		t.Fatal(raw, err)
	}
	networks = slices.DeleteFunc(networks, func(network podman.NetworkUnit) bool { return network.Owner != "nas-v2-web.service" })
	if len(networks) != 2 {
		t.Fatal(raw)
	}
	container := string(system.Files[filepath.Join(root, "quadlet", "nas-v2-web.container")])
	if !strings.Contains(container, "Network="+networks[0].Reference+"\n") || !strings.Contains(container, `PublishPort=`+appspec.Publication("web", "", 8080)+`:1000:8080/tcp`) {
		t.Fatal(container)
	}
	raw = projectionOutput(t, 0, effective, "firewall-project", "--scope", "applications")
	var firewall struct {
		Objects []struct{ Kind, Interface string }
	}
	if err := json.Unmarshal([]byte(raw), &firewall); err != nil {
		t.Fatal(err)
	}
	for _, obj := range firewall.Objects {
		if obj.Kind == "zone" && obj.Interface != "" && strings.Contains(networks[0].Source, "InterfaceName="+obj.Interface+"\n") {
			return
		}
	}
	t.Fatalf("no firewall zone for %s in %s", networks[0].Source, raw)
}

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

func TestValidateArgumentsAndScope(t *testing.T) {
	if message := projectionOutput(t, 2, "", "validate", "unexpected"); !strings.Contains(message, "unexpected positional arguments") {
		t.Fatal(message)
	}
	if message := projectionOutput(t, 2, "", "validate", "--platform", "inventory.json", "--no-platform"); !strings.Contains(message, "mutually exclusive") {
		t.Fatal(message)
	}
	var out, diag bytes.Buffer
	if code := run(t.Context(), "nas-v2", []string{"validate", "--help"}, strings.NewReader(""), &out, &diag); code != 0 ||
		!strings.Contains(diag.String(), "schema and semantic rules") {
		t.Fatalf("validate help: %d, %s", code, &diag)
	}
}
