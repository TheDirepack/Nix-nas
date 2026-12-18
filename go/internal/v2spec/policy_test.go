package v2spec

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
	for _, command := range []string{"/bin/true", "/", "relative"} {
		err := validateRuntime("demo", object{"type": "exec", "command": []any{command}})
		if (err == nil) != (command == "/bin/true") {
			t.Errorf("validateRuntime(%q) = %v", command, err)
		}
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

func TestListenerPortCoverage(t *testing.T) {
	listeners := map[socketKey]string{}
	port := object{"protocol": "tcp", "exposure": object{"port": 8080}}
	if err := registerListener(listeners, port, "single", "$.demo", true); err != nil {
		t.Fatal(err)
	}
	if len(listeners) != 1 || listeners[socketKey{"tcp", 8080}] != "single" {
		t.Fatalf("single listener bindings = %v", listeners)
	}
	band := object{"protocol": "udp", "exposure": object{"start": 80, "end": 81}}
	if err := registerListener(listeners, band, "range", "$.demo", true); err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{80, 81} {
		if listeners[socketKey{"udp", port}] != "range" {
			t.Errorf("listener range missing port %d: %v", port, listeners)
		}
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
	} {
		var reserved *DocumentError
		err := registerListener(map[socketKey]string{}, exposure, "demo", "$.demo", true)
		if !errors.As(err, &reserved) || reserved.Code != "listener-reserved" {
			t.Errorf("registerListener(%v) = %v", exposure, err)
		}
	}
}

func TestListenerTargetPortIsCheckedOnlyOnTheHostNetwork(t *testing.T) {
	listener := object{"protocol": "tcp", "exposure": object{"port": 8444}, "targetPort": 8443}
	if err := registerListener(map[socketKey]string{}, listener, "demo", "$.demo", true); err != nil {
		t.Fatal(err)
	}
	// An isolated container serving on its own port 80 is published, not forwarded to the host.
	container := object{"protocol": "tcp", "exposure": object{"port": 18080}, "targetPort": 80}
	if err := registerListener(map[socketKey]string{}, container, "demo", "$.demo", false); err != nil {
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

func FuzzRootRouteOverlap(f *testing.F) {
	f.Add("/api/")
	f.Add("/api/users/")
	f.Fuzz(func(t *testing.T, raw string) {
		path, err := canonicalRoute(raw, "$.route")
		if err != nil || path == "/" {
			return
		}
		for _, paths := range [][]string{{"/", path}, {path, "/"}} {
			registry := map[string]string{}
			if err := registerRoute(registry, paths[0], "first", "$.route"); err != nil {
				t.Fatal(err)
			}
			var documentErr *DocumentError
			if err := registerRoute(registry, paths[1], "second", "$.route"); !errors.As(err, &documentErr) ||
				documentErr.Code != "route-overlap" {
				t.Fatalf("routes %v returned %v", paths, err)
			}
		}
	})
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
    runtime: {type: exec, command: [/bin/true]}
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
	if err := compile("[443, 80, 8443]"); err != nil {
		t.Fatalf("an isolated workload reaching Caddy was refused: %v", err)
	}
	for _, ports := range []string{"[22]", "[8443, 5353]"} {
		var documentErr *DocumentError
		if err := compile(ports); !errors.As(err, &documentErr) || documentErr.Code != "network-policy" ||
			!strings.Contains(documentErr.Path, "allowedHostPorts") {
			t.Errorf("allowedHostPorts %s returned %v", ports, err)
		}
	}
}
