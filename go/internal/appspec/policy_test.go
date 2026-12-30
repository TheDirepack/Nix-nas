package appspec

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestRuntimePathsAndDependencyCycles(t *testing.T) {
	for _, path := range []string{"relative/path", "/tmp/../etc", "/tmp/\x00bad"} {
		if _, err := absolutePath(path, "$.runtime"); err == nil {
			t.Errorf("absolutePath accepted %q", path)
		}
	}
	if !beneath("/a/b", "/a/b/c") || beneath("/a/b", "/a/c") {
		t.Fatal("path containment did not respect directory boundaries")
	}
	if err := validateRuntime("demo", object{"type": "systemd", "unit": "bad"}); err == nil {
		t.Error("invalid systemd unit accepted")
	}
	services := object{
		"a": object{"workload": object{"kind": "daemon"}, "dependencies": []any{object{"service": "b", "condition": "started"}}},
		"b": object{"workload": object{"kind": "daemon"}, "dependencies": []any{object{"service": "a", "condition": "started"}}},
	}
	var documentErr *DocumentError
	if err := validateDependencies(services, []string{"a", "b"}); !errors.As(err, &documentErr) ||
		!strings.Contains(documentErr.Code, "cycle") {
		t.Fatalf("dependency cycle returned %v", err)
	}
}

func TestListenersCannotClaimTheManagementPlane(t *testing.T) {
	for _, exposure := range []object{
		{"protocol": "tcp", "exposure": object{"port": 22}},
		{"protocol": "tcp", "exposure": object{"port": 443}, "targetPort": 8443},
		{"protocol": "udp", "exposure": object{"start": 5000, "end": 6000}},
		{"protocol": "udp", "exposure": object{"port": 443}},
		{"protocol": "tcp", "exposure": object{"port": 8022}, "targetPort": 22},
		{"protocol": "udp", "exposure": object{"port": 15353}, "targetPort": 5353},
		{"protocol": "tcp", "exposure": object{"port": 8443}, "targetPort": 443},
		{"protocol": "tcp", "exposure": object{"port": 8443}, "targetPort": 1016},
	} {
		var reserved *DocumentError
		_, err := registerListener(nil, exposure, "demo", "web", "$.demo", true, false)
		if !errors.As(err, &reserved) || reserved.Code != "listener-reserved" {
			t.Errorf("registerListener(%v) = %v", exposure, err)
		}
	}
}

func TestListenerTargetPortIsCheckedOnlyOnTheHostNetwork(t *testing.T) {
	listener := object{"protocol": "tcp", "exposure": object{"port": 8444}, "targetPort": 8443}
	if _, err := registerListener(nil, listener, "demo", "web", "$.demo", true, false); err != nil {
		t.Fatal(err)
	}
	// An isolated container serving on its own port 80 is published, not forwarded to the host.
	container := object{"protocol": "tcp", "exposure": object{"port": 18080}, "targetPort": 80}
	if _, err := registerListener(nil, container, "demo", "web", "$.demo", false, true); err != nil {
		t.Fatal(err)
	}
}

func TestRouteRegistrationAllowsDistinctDescendants(t *testing.T) {
	registry := map[string]string{}
	for _, path := range []string{"/api/v1/", "/api/v2/"} {
		if err := registerRoute(registry, path, path, "$.route"); err != nil {
			t.Fatal(err)
		}
	}
	var duplicate *DocumentError
	if err := registerRoute(registry, "/api/v1/", "another service", "$.route"); !errors.As(err, &duplicate) ||
		duplicate.Code != "route-conflict" {
		t.Fatalf("duplicate route returned %v", err)
	}
}

func TestManagedFileNormalizationAndRuntimeRejection(t *testing.T) {
	file, err := os.Open("../../../schemas/managed-services-v3.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	schema, err := LoadSchema(file)
	if err != nil {
		t.Fatal(err)
	}
	document, err := Parse([]byte(`
schemaVersion: 3
services:
  demo:
    name: Demo
    workload: {kind: daemon}
    runtime: {type: systemd, unit: demo.service}
    files:
      - id: primary
        destination: /etc/demo/config.yaml
        sensitivity: non-secret
        content: {literal: "enabled: true"}
`))
	if err != nil {
		t.Fatal(err)
	}
	original := cloneValue(document).(object)
	normalized, err := schema.Normalize(document)
	if err != nil {
		t.Fatal(err)
	}
	entry := items(normalized["services"].(object)["demo"].(object), "files")[0].(object)
	if entry["delivery"] != "generation" || entry["mode"] != "0444" || entry["onChange"] != "restart" {
		t.Fatalf("managed file defaults = %v", entry)
	}
	if !reflect.DeepEqual(document, original) {
		t.Fatalf("normalization changed input from %v to %v", original, document)
	}
	var documentErr *DocumentError
	if _, err := schema.Compile(document, nil); !errors.As(err, &documentErr) ||
		documentErr.Code != "managed-file-unavailable" {
		t.Fatalf("compiling managed file returned %v", err)
	}
}

func TestIsolatedWorkloadsReachCaddyButNotSSHOrMDNS(t *testing.T) {
	file, err := os.Open("../../../schemas/managed-services-v3.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	schema, err := LoadSchema(file)
	if err != nil {
		t.Fatal(err)
	}
	compile := func(ports string) error {
		document, err := Parse([]byte(`
schemaVersion: 3
services:
  demo:
    name: Demo
    workload: {kind: daemon}
    runtime: {type: oci, image: "registry.example/demo@sha256:` + strings.Repeat("a", 64) + `"}
    network: {mode: isolated, allowedHostPorts: ` + ports + `}
`))
		if err != nil {
			t.Fatal(err)
		}
		_, err = schema.Compile(document, nil)
		return err
	}
	if err := compile("[443, 80, 8443, 1001, 1019]"); err != nil {
		t.Fatalf("an isolated workload reaching Caddy was refused: %v", err)
	}
	for _, ports := range []string{"[22]", "[8443, 5353]", "[1002]", "[1018]"} {
		var documentErr *DocumentError
		if err := compile(ports); !errors.As(err, &documentErr) || documentErr.Code != "network-policy" ||
			!strings.Contains(documentErr.Path, "allowedHostPorts") {
			t.Errorf("allowedHostPorts %s returned %v", ports, err)
		}
	}
}

func TestUnixHTTPRouteRequiresAdoptedUnit(t *testing.T) {
	schema := loadTestSchema(t)
	for _, test := range []struct{ runtime, network, socket, code string }{
		{"type: systemd, unit: copyparty.service", "host", "/run/copyparty/http.sock", ""},
		{"type: systemd, unit: copyparty.service", "host", "/run/nas-old-versions/http.sock", ""},
		{"type: systemd, unit: example.service", "host", "/run/caddy/admin.sock", "route-target"},
		{"type: systemd, unit: example.service", "host", "/run/nas-unlock/unlock.sock", "route-target"},
		{"type: systemd, unit: example.service", "host", "/run/nas-control/activate/app-web.sock", "route-target"},
		{"type: systemd, unit: example.service", "host", "/run/authentik-server/http.sock", "route-target"},
		{"type: systemd, unit: example.service", "host", "/run/tailscale/tailscaled.sock", "route-target"},
		{"type: systemd, unit: example.service", "host", "/run/nas-mcp.sock", "route-target"},
		{"type: oci, image: example", "host", "/run/nas-unlock/unlock.sock", "route-target"},
		{"type: oci, image: example", "none", "/run/copyparty/http.sock", "route-target"},
		{"type: compose, source: /var/lib/nas-control/apps/demo/compose.yaml", "host", "/run/copyparty/http.sock", "route-target"},
		{"type: vm, source: /var/lib/nas-control/apps/demo/domain.xml", "host", "/run/copyparty/http.sock", "route-target"},
	} {
		doc, err := Parse([]byte("schemaVersion: 3\nservices:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {" + test.runtime +
			"}\n    network: {mode: " + test.network + "}\n    routes: {web: {target: {type: unix-http, socket: " + test.socket +
			"}, exposure: {type: path, paths: [/demo]}, auth: {mode: public}}}\n"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = schema.Compile(doc, nil)
		var documentErr *DocumentError
		if test.code == "" && err != nil || test.code != "" && (!errors.As(err, &documentErr) || documentErr.Code != test.code) {
			t.Errorf("%+v: %v", test, err)
		}
	}
}
