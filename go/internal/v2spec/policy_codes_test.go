package v2spec

import (
	"errors"
	"strings"
	"testing"
	"unicode"
)

const policyHead = `
schemaVersion: 3
storageResources:
  data: {path: /srv/data, stateClass: authoritative}
  scoped: {path: /srv/scoped, stateClass: derived, scope: user, pathTemplate: "/srv/scoped/{user}"}
credentials:
  token: {path: /run/nas-secrets/token}
`

func compileCode(t *testing.T, document string) string {
	t.Helper()
	parsed, err := Parse([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	_, err = loadTestSchema(t).Compile(parsed, nil)
	if err == nil {
		return ""
	}
	var documentErr *DocumentError
	if !errors.As(err, &documentErr) {
		t.Fatalf("compile returned %T: %v", err, err)
	}
	return documentErr.Code
}

func service(extra string) string {
	return `
services:
  demo:
    name: Demo
    workload: {kind: daemon}
    runtime: {type: exec, command: [/bin/true]}
` + extra
}

func TestCompileRefusesWithTheDocumentedCode(t *testing.T) {
	const apps = "/var/lib/nas-control/apps/demo/"
	for _, test := range []struct {
		name, head, services, code string
	}{
		{"baseline", policyHead, service(""), ""},
		{"storage path unclean", "schemaVersion: 3\nstorageResources:\n  data: {path: /srv/../etc, stateClass: authoritative}\n", service(""), "unsafe-path"},
		{"storage path relative", "schemaVersion: 3\nstorageResources:\n  data: {path: srv/data, stateClass: authoritative}\n", service(""), "unsafe-path"},
		{"storage path control", "schemaVersion: 3\nstorageResources:\n  data: {path: \"/srv/a\\x01b\", stateClass: authoritative}\n", service(""), "unsafe-path"},
		{"scope template missing", "schemaVersion: 3\nstorageResources:\n  data: {path: /srv/d, stateClass: derived, scope: instance, pathTemplate: \"/srv/{user}\"}\n", service(""), "storage-template"},
		{"cache backup", "schemaVersion: 3\nstorageResources:\n  data: {path: /srv/d, stateClass: cache, backup: {enabled: true}}\n", service(""), "backup-state-class"},
		{"snapshot needs dataset", "schemaVersion: 3\nstorageResources:\n  data: {path: /srv/d, stateClass: authoritative, backup: {enabled: true, consistency: zfs-snapshot}}\n", service(""), "backup-consistency"},
		{"credential outside root", "schemaVersion: 3\ncredentials:\n  token: {path: /etc/shadow}\n", service(""), "credential-path"},
		{"credential traversal", "schemaVersion: 3\ncredentials:\n  token: {path: /run/nas-secrets/../shadow}\n", service(""), "unsafe-path"},
		{"mount traversal", policyHead, service("    storage: [{resource: data, mountPath: /a/../b}]\n"), "unsafe-path"},
		{"mount conflict", policyHead, service("    storage: [{resource: data, mountPath: /a}, {resource: data, mountPath: /a}]\n"), "storage-conflict"},
		{"mount nested is allowed", policyHead, service("    storage: [{resource: data, mountPath: /a}, {resource: data, mountPath: /a/b}]\n"), ""},
		{"unknown resource", policyHead, service("    storage: [{resource: nope, mountPath: /a}]\n"), "missing-reference"},
		{"vm storage tag", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: vm, source: " + apps + "vm.yaml}\n    storage: [{resource: data, mountPath: /a}]\n", "vm-storage"},
		{"vm source escape", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: vm, source: /etc/vm.yaml}\n", "path-containment"},
		{"vm source traversal", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: vm, source: " + apps + "../other/vm.yaml}\n", "unsafe-path"},
		{"compose storage target", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: compose, source: " + apps + "c.yaml}\n    storage: [{resource: data, mountPath: /a}]\n", "compose-target"},
		{"exec root", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/]}\n", "runtime-command"},
		{"exec relative is a schema error", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [true]}\n", "schema-validation"},
		{"systemd unit", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.slice}\n", "runtime-unit"},
		{"reserved unit sshd.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: sshd.service}\n", "runtime-unit"},
		{"reserved unit caddy.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: caddy.service}\n", "runtime-unit"},
		{"reserved unit nas-unlock-api.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-unlock-api.service}\n", "runtime-unit"},
		{"reserved unit nas-protected-services.target", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-protected-services.target}\n", "runtime-unit"},
		{"reserved unit firewalld.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: firewalld.service}\n", "runtime-unit"},
		{"reserved unit systemd-logind.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: systemd-logind.service}\n", "runtime-unit"},
		{"reserved unit nas-v2-demo.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-v2-demo.service}\n", "runtime-unit"},
		{"reserved unit authentik-worker.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: authentik-worker.service}\n", "runtime-unit"},
		{"adopted platform unit", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-cockpit-sso.service}\n", ""},
		{"session runtime", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: session}\n    runtime: {type: exec, command: [/bin/true]}\n", "runtime-session"},
		{"listener reserved", policyHead, service("    listeners: {web: {protocol: tcp, exposure: {port: 443}}}\n"), "listener-reserved"},
		{"listener range reaches reserved", policyHead, service("    listeners: {web: {protocol: udp, exposure: {start: 5000, end: 6000}}}\n"), "listener-reserved"},
		{"listener range beside reserved", policyHead, service("    listeners: {web: {protocol: tcp, exposure: {start: 23, end: 79}}}\n"), ""},
		{"listener inverted range", policyHead, service("    listeners: {web: {protocol: tcp, exposure: {start: 9000, end: 8000}}}\n"), "listener-range"},
		{"listener remapped range", policyHead, service("    listeners: {web: {protocol: tcp, exposure: {start: 8000, end: 8001}, targetPort: 80}}\n"), "listener-target-port"},
		{"network both", "schemaVersion: 3\nnetworkProfiles: {p: {mode: host}}\n", service("    network: {mode: host}\n    networkProfile: p\n"), "network-policy"},
		{"network unknown profile", policyHead, service("    networkProfile: nope\n"), "missing-reference"},
		{"vlan not isolated", policyHead, service("    network: {mode: host, vlanId: 20}\n"), "network-vlan"},
		{"vlan native", policyHead, service("    network: {mode: isolated, vlanId: 20}\n"), "network-vlan-runtime"},
		{"isolated native", policyHead, service("    network: {mode: isolated}\n"), "network-isolated-runtime"},
		{"profile vlan not isolated", "schemaVersion: 3\nnetworkProfiles: {p: {mode: host, vlanId: 20}}\n", service(""), "network-vlan"},
		{"session endpoints", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: session}\n    runtime: {type: oci, image: example}\n    listeners: {web: {protocol: tcp, exposure: {port: 8080}}}\n", "network-session-endpoints"},
		{"route outpost", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/outpost.goauthentik.io/x]}, auth: {mode: public}}}\n"), "route-reserved"},
		{"route outpost case and escape", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/Outpost%2Egoauthentik.io]}, auth: {mode: public}}}\n"), "route-reserved"},
		{"route cockpit prefix", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/cockpit/x]}, auth: {mode: public}}}\n"), "route-reserved"},
		{"route outpost on a hostname", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [a.example], path: /outpost.goauthentik.io}, auth: {mode: public}}}\n"), "route-reserved"},
		{"route dot segment", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a/../b]}, auth: {mode: public}}}\n"), "route-path"},
		{"route escaped dot segment", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a/%2e%2e/b]}, auth: {mode: public}}}\n"), "route-path"},
		{"route escaped separator", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a%2f..%2fb]}, auth: {mode: public}}}\n"), "route-path"},
		{"route escaped control", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a%00b]}, auth: {mode: public}}}\n"), "route-wildcard"},
		{"route escaped backslash", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a%5Cb]}, auth: {mode: public}}}\n"), "route-wildcard"},
		{"route wildcard", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a*]}, auth: {mode: public}}}\n"), "route-wildcard"},
		{"route unicode space", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [\"/a\\u00a0b\"]}, auth: {mode: public}}}\n"), "route-wildcard"},
		{"route placeholder", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [\"/{http.request.header.X}\"]}, auth: {mode: public}}}\n"), "route-wildcard"},
		{"route escaped open brace", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a%7Bb]}, auth: {mode: public}}}\n"), "route-wildcard"},
		{"route escaped braces", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a%7Bb%7D]}, auth: {mode: public}}}\n"), "route-wildcard"},
		{"route escaped close brace lower case", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a%7db]}, auth: {mode: public}}}\n"), "route-wildcard"},
		{"route placeholder on a hostname", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [a.example], path: \"/{x}\"}, auth: {mode: public}}}\n"), "route-wildcard"},
		{"route bad escape", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a%zz]}, auth: {mode: public}}}\n"), "route-encoding"},
		{"route bad utf8", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/a%ff]}, auth: {mode: public}}}\n"), "route-encoding"},
		{"route duplicate", policyHead, service("    routes: {a: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: public}}, b: {target: {type: http, port: 8081}, exposure: {type: path, paths: [/x/]}, auth: {mode: public}}}\n"), "route-conflict"},
		{"route root overlap", policyHead, service("    routes: {a: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/]}, auth: {mode: public}}, b: {target: {type: http, port: 8081}, exposure: {type: path, paths: [/x]}, auth: {mode: public}}}\n"), "route-overlap"},
		{"route nested is allowed", policyHead, service("    routes: {a: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: public}}, b: {target: {type: http, port: 8081}, exposure: {type: path, paths: [/x/y]}, auth: {mode: public}}}\n"), ""},
		{"route public capability", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: public, capability: access}}}\n"), "route-auth"},
		{"route undeclared capability", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: identity, capability: admin}}}\n"), "capability-reference"},
		{"route declared capability", policyHead, service("    authorization: {capabilities: [{id: admin, title: Admin}]}\n    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: identity, capability: admin}}}\n"), ""},
		{"capability duplicate", policyHead, service("    authorization: {capabilities: [{id: admin, title: A}, {id: admin, title: B}]}\n"), "capability-duplicate"},
		{"cockpit wrong path", policyHead, "services:\n  cockpit:\n    name: C\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-cockpit-sso.service}\n    authorization: {capabilities: [{id: admin, title: Admin}]}\n    routes: {web: {target: {type: unix-http, socket: /run/nas-cockpit-sso/ws.sock}, exposure: {type: path, paths: [/other]}, auth: {mode: identity, capability: admin}}}\n", "cockpit-route"},
		{"cockpit public", policyHead, "services:\n  cockpit:\n    name: C\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-cockpit-sso.service}\n    routes: {web: {target: {type: unix-http, socket: /run/nas-cockpit-sso/ws.sock}, exposure: {type: path, paths: [/cockpit]}, auth: {mode: public}}}\n", "cockpit-route"},
		{"credential file needs a path", policyHead, service("    credentials: [{credential: token, use: file}]\n"), "credential-attachment"},
		{"credential unknown", policyHead, service("    credentials: [{credential: nope, use: environment-file}]\n"), "missing-reference"},
		{"credential mount traversal", policyHead, service("    credentials: [{credential: token, use: file, mountPath: /a/../b}]\n"), "unsafe-path"},
		{"gpu shared on a vm", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: vm, source: " + apps + "vm.yaml}\n    resources: {accelerators: [{kind: gpu}]}\n", "gpu-passthrough"},
		{"gpu without pci selector", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: vm, source: " + apps + "vm.yaml}\n    resources: {accelerators: [{kind: gpu, mode: passthrough, device: \"/dev/dri/card0\"}]}\n", "gpu-passthrough"},
		{"gpu passthrough on a vm", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: vm, source: " + apps + "vm.yaml}\n    resources: {accelerators: [{kind: gpu, mode: passthrough, device: \"pci:0000:01:00.0\"}]}\n", ""},
		{"gpu passthrough outside a vm", policyHead, service("    resources: {accelerators: [{kind: gpu, mode: passthrough}]}\n"), "gpu-mode"},
		{"gpu compose target", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: compose, source: " + apps + "c.yaml}\n    resources: {accelerators: [{kind: gpu}]}\n", "compose-target"},
		{"dependency self", policyHead, service("    dependencies: [{service: demo, condition: started}]\n"), "dependency-self"},
		{"dependency duplicate", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n    dependencies: [{service: other, condition: started}, {service: other, condition: started}]\n  other:\n    name: Other\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n", "dependency-duplicate"},
		{"dependency missing", policyHead, service("    dependencies: [{service: nope, condition: started}]\n"), "missing-reference"},
		{"dependency disabled", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n    dependencies: [{service: other, condition: started}]\n  other:\n    name: Other\n    enabled: false\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n", "dependency-disabled"},
		{"dependency completed needs a job", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n    dependencies: [{service: other, condition: completed}]\n  other:\n    name: Other\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n", "dependency-condition"},
		{"dependency ready needs probes", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n    dependencies: [{service: other}]\n  other:\n    name: Other\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n", "dependency-condition"},
		{"dependency cycle", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n    dependencies: [{service: other, condition: started}]\n  other:\n    name: Other\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n    dependencies: [{service: demo, condition: started}]\n", "dependency-cycle"},
		{"on-demand needs idle", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon, activation: on-demand}\n    runtime: {type: exec, command: [/bin/true]}\n", "workload-lifecycle"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if code := compileCode(t, test.head+test.services); code != test.code {
				t.Errorf("code %q, want %q", code, test.code)
			}
		})
	}
}

func TestUnicodeSpaceBytesMatchTheRuneTable(t *testing.T) {
	for r := rune(0); r <= 0x10ffff; r++ {
		route := "/a" + string(r) + "b"
		_, err := canonicalRoute(route, "$")
		want := r < 0x20 || r == 0x7f || strings.ContainsRune("*?#\\ {}", r) || isSpaceRune(r)
		if r >= 0xd800 && r < 0xe000 {
			continue
		}
		if (err != nil) != want && r != '%' && r != '/' && r != '.' {
			t.Errorf("U+%04X: error %v, want refusal %v", r, err, want)
		}
	}
}

func isSpaceRune(r rune) bool { return unicode.IsSpace(r) }
