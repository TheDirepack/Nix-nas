package appspec

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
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
    runtime: {type: systemd, unit: demo.service}
` + extra
}

func routeOn(host string, port int) string {
	return fmt.Sprintf("    routes: {web: {target: {type: http, host: %q, port: %d}, exposure: {type: path, paths: [/PATH]}, auth: {mode: public}}}\n", host, port)
}

// publicationPair declares two containers, each with its own network mode and exposure.
func publicationPair(firstMode, first, secondMode, second string) string {
	const container = "  %s:\n    name: App\n    workload: {kind: daemon}\n    runtime: {type: oci, image: example}\n    network: {mode: %s}\n%s"
	return "services:\n" + fmt.Sprintf(container, "one", firstMode, strings.ReplaceAll(first, "PATH", "one")) +
		fmt.Sprintf(container, "two", secondMode, strings.ReplaceAll(second, "PATH", "two"))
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
		{"snapshot needs dataset", "schemaVersion: 3\nstorageResources:\n  data: {path: /srv/d, stateClass: authoritative, backup: {enabled: true, consistency: snapshot}}\n", service(""), "backup-consistency"},
		{"control plane storage", "schemaVersion: 3\nstorageResources:\n  data: {path: /var/lib/nas-control-plane/nas-secrets, stateClass: authoritative}\n", strings.Replace(service("    storage: [{resource: data, mountPath: /cp}]\n"), "type: systemd, unit: demo.service", "type: oci, image: example", 1), "storage-protected"},
		{"storage around the control plane", "schemaVersion: 3\nstorageResources:\n  data: {path: /var, stateClass: authoritative}\n", strings.Replace(service("    storage: [{resource: data, mountPath: /cp}]\n"), "type: systemd, unit: demo.service", "type: oci, image: example", 1), "storage-protected"},
		{"python module", policyHead, strings.Replace(service(""), "type: systemd, unit: demo.service", "type: python, entrypoint: {module: demo}", 1), ""},
		{"python as root", policyHead, strings.Replace(service(""), "type: systemd, unit: demo.service", "type: python, entrypoint: {module: demo}, uid: 0", 1), "schema-validation"},
		{"python writes as nobody", policyHead, strings.Replace(service("    storage: [{resource: data, mountPath: /a, access: write}]\n"), "type: systemd, unit: demo.service", "type: python, entrypoint: {module: demo}", 1), "runtime-identity"},
		{"python writes as its own uid", policyHead, strings.Replace(service("    storage: [{resource: data, mountPath: /a, access: write}]\n"), "type: systemd, unit: demo.service", "type: python, entrypoint: {module: demo}, uid: 1500", 1), ""},
		{"python script outside its source", policyHead, strings.Replace(service(""), "type: systemd, unit: demo.service", "type: python, entrypoint: {script: ../demo.py}", 1), "runtime-command"},
		{"python source of another application", policyHead, strings.Replace(service(""), "type: systemd, unit: demo.service", "type: python, entrypoint: {module: demo}, source: /var/lib/nas-control/apps/other/src", 1), "path-containment"},
		{"python image option", policyHead, strings.Replace(service(""), "type: systemd, unit: demo.service", "type: python, entrypoint: {module: demo}, image: \"--volume=/:/host\"", 1), "runtime-image"},
		{"capability by its Linux name", policyHead, strings.Replace(service("    sandbox: {addCapabilities: [CAP_SYS_ADMIN]}\n"), "type: systemd, unit: demo.service", "type: oci, image: example", 1), "schema-validation"},
		{"capability without a sandbox", policyHead, service("    sandbox: {addCapabilities: [bind-low-ports]}\n"), "capability-grant"},
		{"file capability in a container", policyHead, strings.Replace(service("    sandbox: {mode: strict, addCapabilities: [own-files]}\n"), "type: systemd, unit: demo.service", "type: oci, image: example", 1), ""},
		{"file capability on the host", policyHead, service("    sandbox: {mode: strict, addCapabilities: [own-files]}\n"), "capability-grant"},
		{"network capability", policyHead, strings.Replace(service("    sandbox: {mode: strict, addCapabilities: [administer-network]}\n"), "type: systemd, unit: demo.service", "type: oci, image: example", 1), ""},
		{"network capability on the host network", policyHead, strings.Replace(service("    sandbox: {mode: strict, addCapabilities: [administer-network]}\n    network: {mode: host}\n"), "type: systemd, unit: demo.service", "type: oci, image: example", 1), "capability-grant"},
		{"image option", policyHead, strings.Replace(service(""), "type: systemd, unit: demo.service", "type: oci, image: \"--volume=/:/host\"", 1), "runtime-image"},
		{"image transport", policyHead, strings.Replace(service(""), "type: systemd, unit: demo.service", "type: oci, image: \"dir:/etc\"", 1), "runtime-image"},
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
		{"removed exec runtime", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: exec, command: [/bin/true]}\n", "schema-validation"},
		{"reserved service ID", policyHead, "services:\n  nas-backups:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.service}\n", "service-id"},
		{"reserved operation ID", policyHead, "services:\n  protected-restart:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.service}\n", "service-id"},
		{"systemd unit", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.slice}\n", "runtime-unit"},
		{"reserved unit sshd.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: sshd.service}\n", "runtime-unit"},
		{"reserved unit caddy.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: caddy.service}\n", "runtime-unit"},
		{"reserved unit nas-unlock-api.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-unlock-api.service}\n", "runtime-unit"},
		{"reserved unit nas-protected-services.target", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-protected-services.target}\n", "runtime-unit"},
		{"reserved unit firewalld.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: firewalld.service}\n", "runtime-unit"},
		{"reserved unit systemd-logind.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: systemd-logind.service}\n", "runtime-unit"},
		{"reserved unit nas-v2-demo.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-v2-demo.service}\n", "runtime-unit"},
		{"reserved unit authentik-worker.service", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: authentik-worker.service}\n", "runtime-unit"},
		{"appliance unit", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: nas-cockpit-sso.service}\n", "runtime-unit"},
		{"session runtime", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: session}\n    runtime: {type: systemd, unit: demo.service}\n", "runtime-session"},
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
		{"route home page", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/]}, auth: {mode: public}}}\n"), "route-reserved"},
		{"route sign-in", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/Identity/x]}, auth: {mode: public}}}\n"), "route-reserved"},
		{"route setup", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/setup]}, auth: {mode: public}}}\n"), "route-reserved"},
		{"route unlock", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/unlock/]}, auth: {mode: public}}}\n"), "route-reserved"},
		{"route root and path on a hostname", policyHead, service("    routes: {a: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [a.example]}, auth: {mode: upstream}}, b: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [a.example], path: /webhook}, auth: {mode: public}}}\n"), ""},
		{"disabled application blocks no path", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: public}}}\n") + "  old:\n    name: Old\n    enabled: false\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: old.service}\n    routes: {web: {target: {type: http, port: 8081}, exposure: {type: path, paths: [/x]}, auth: {mode: public}}}\n", ""},
		{"route cockpit prefix", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/cockpit/x]}, auth: {mode: public}}}\n"), "route-reserved"},
		{"route sign-in on a hostname", policyHead, service("    routes: {a: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [a.example]}, auth: {mode: identity}}}\n"), "route-auth"},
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

		{"route nested is allowed", policyHead, service("    routes: {a: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: public}}, b: {target: {type: http, port: 8081}, exposure: {type: path, paths: [/x/y]}, auth: {mode: public}}}\n"), ""},
		{"route public capability", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: public, capability: access}}}\n"), "route-auth"},
		{"route undeclared capability", policyHead, service("    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: identity, capability: admin}}}\n"), "capability-reference"},
		{"route declared capability", policyHead, service("    authorization: {capabilities: [{id: admin, title: Admin}]}\n    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/x]}, auth: {mode: identity, capability: admin}}}\n"), ""},
		{"capability duplicate", policyHead, service("    authorization: {capabilities: [{id: admin, title: A}, {id: admin, title: B}]}\n"), "capability-duplicate"},
		{"credential file needs a path", policyHead, service("    credentials: [{credential: token, use: file}]\n"), "credential-attachment"},
		{"credential unknown", policyHead, service("    credentials: [{credential: nope, use: environment-file}]\n"), "missing-reference"},
		{"credential mount traversal", policyHead, service("    credentials: [{credential: token, use: file, mountPath: /a/../b}]\n"), "unsafe-path"},
		{"gpu shared on a vm", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: vm, source: " + apps + "vm.yaml}\n    resources: {accelerators: [{kind: gpu}]}\n", "gpu-passthrough"},
		{"gpu without pci selector", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: vm, source: " + apps + "vm.yaml}\n    resources: {accelerators: [{kind: gpu, mode: passthrough, device: \"/dev/dri/card0\"}]}\n", "gpu-passthrough"},
		{"gpu passthrough on a vm", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: vm, source: " + apps + "vm.yaml}\n    resources: {accelerators: [{kind: gpu, mode: passthrough, device: \"pci:0000:01:00.0\"}]}\n", ""},
		{"gpu passthrough outside a vm", policyHead, service("    resources: {accelerators: [{kind: gpu, mode: passthrough}]}\n"), "gpu-mode"},
		{"gpu compose target", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: compose, source: " + apps + "c.yaml}\n    resources: {accelerators: [{kind: gpu}]}\n", "compose-target"},
		{"dependency self", policyHead, service("    dependencies: [{service: demo, condition: started}]\n"), "dependency-self"},
		{"dependency duplicate", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.service}\n    dependencies: [{service: other, condition: started}, {service: other, condition: started}]\n  other:\n    name: Other\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: other.service}\n", "dependency-duplicate"},
		{"dependency missing", policyHead, service("    dependencies: [{service: nope, condition: started}]\n"), "missing-reference"},
		{"dependency disabled", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.service}\n    dependencies: [{service: other, condition: started}]\n  other:\n    name: Other\n    enabled: false\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: other.service}\n", "dependency-disabled"},
		{"dependency completed needs a job", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.service}\n    dependencies: [{service: other, condition: completed}]\n  other:\n    name: Other\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: other.service}\n", "dependency-condition"},
		{"dependency ready needs probes", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.service}\n    dependencies: [{service: other}]\n  other:\n    name: Other\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: other.service}\n", "dependency-condition"},
		{"dependency cycle", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: demo.service}\n    dependencies: [{service: other, condition: started}]\n  other:\n    name: Other\n    workload: {kind: daemon}\n    runtime: {type: systemd, unit: other.service}\n    dependencies: [{service: demo, condition: started}]\n", "dependency-cycle"},
		{"on-demand needs idle", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon, activation: on-demand}\n    runtime: {type: systemd, unit: demo.service}\n", "workload-lifecycle"},
		{"credential compose target", policyHead, "services:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    runtime: {type: compose, source: " + apps + "c.yaml}\n    credentials: [{credential: token, use: file, mountPath: /a}]\n", "compose-target"},
		{"listener conflict", policyHead, service("    listeners: {a: {protocol: tcp, exposure: {port: 9000}}, b: {protocol: tcp, exposure: {start: 8990, end: 9010}}}\n"), "listener-conflict"},
		{"listener protocols do not conflict", policyHead, service("    listeners: {a: {protocol: tcp, exposure: {port: 9000}}, b: {protocol: udp, exposure: {port: 9000}}}\n"), ""},
		{"cockpit socket under another service", policyHead, service("    routes: {web: {target: {type: unix-http, socket: /run/nas-cockpit-sso/ws.sock}, exposure: {type: path, paths: [/cockpit]}, auth: {mode: public}}}\n"), "cockpit-route"},
		{"isolated routes share a port", policyHead, publicationPair("isolated", routeOn("127.0.0.1", 8080), "isolated", routeOn("127.0.0.1", 8080)), ""},
		{"isolated route on the port of a host application", policyHead, publicationPair("isolated", routeOn("127.0.0.1", 8080), "host", routeOn("LocalHost", 8080)), ""},
		{"isolated route to another machine", policyHead, publicationPair("isolated", routeOn("192.0.2.1", 8080), "host", ""), "route-target"},
		{"isolated route to a Unix socket", policyHead, publicationPair("isolated", "    routes: {web: {target: {type: unix-http, socket: /srv/app.sock}, exposure: {type: path, paths: [/one]}, auth: {mode: public}}}\n", "host", ""), "route-target"},
		{"listener on the publication port", policyHead, service("    listeners: {a: {protocol: tcp, exposure: {start: 990, end: 1010}}}\n"), "listener-reserved"},
		{"native routes share an upstream", policyHead, publicationPair("host", routeOn("127.0.0.1", 8080), "host", routeOn("127.0.0.1", 8080)), ""},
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

func TestAuthorityFilesCannotOverrideEachOther(t *testing.T) {
	const head = "schemaVersion: 3\n"
	large := bytes.Repeat([]byte("#"), maxYAMLBytes/2+1)
	for _, tc := range []struct {
		name  string
		files map[string]string
		code  string
	}{
		{"separate services", map[string]string{"a": head + "services: {a: {}}\n", "b": head + "services: {b: {}}\n"}, ""},
		{"none", nil, "yaml-empty"},
		{"same service", map[string]string{"a": head + "services: {a: {}}\n", "b": head + "services: {a: {}}\n"}, "duplicate-entry"},
		{"same scalar", map[string]string{"a": head + "generation: 1\n", "b": head + "generation: 1\n"}, "duplicate-entry"},
		{"other version", map[string]string{"a": head, "b": "schemaVersion: 2\n"}, "duplicate-entry"},
		{"missing version", map[string]string{"a": head, "b": "services: {}\n"}, "schema"},
		{"section is a list", map[string]string{"a": head, "b": head + "services: []\n"}, "schema"},
		{"shared size budget", map[string]string{"a": head + string(large), "b": head + string(large)}, "yaml-size"},
		{"invalid UTF-8", map[string]string{"a": head + "generation: \xff\n"}, "yaml-parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string][]byte{}
			for name, data := range tc.files {
				files[name] = []byte(data)
			}
			_, err := ParseFiles(files)
			var documentErr *DocumentError
			if errors.As(err, &documentErr) != (tc.code != "") || tc.code != "" && documentErr.Code != tc.code {
				t.Fatalf("error = %v, want %q", err, tc.code)
			}
		})
	}
	if _, err := ReadYAML(bytes.NewReader(make([]byte, maxYAMLBytes+1))); err == nil {
		t.Fatal("oversized input was accepted")
	}
}

func TestHostPathsCannotEscapeThroughSymlinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := checkHostPath(root, filepath.Join(root, "real", "file"), "$"); err != nil {
		t.Fatal(err)
	}
	var documentErr *DocumentError
	if err := checkHostPath(root, filepath.Join(root, "link", "file"), "$"); !errors.As(err, &documentErr) || documentErr.Code != "symlink-escape" {
		t.Fatalf("error = %v", err)
	}
}

func TestPlatformCapabilitiesAreRequired(t *testing.T) {
	document := policyHead + service("    requiresCapabilities: [kvm]\n")
	for _, platform := range []map[string]bool{nil, {"kvm": true}, {"kvm": false}, {}} {
		parsed, err := Parse([]byte(document))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := loadTestSchema(t).Compile(parsed, platform); (err == nil) != (platform == nil || platform["kvm"]) {
			t.Errorf("platform %v: error = %v", platform, err)
		}
	}
}

func TestNetworksAndPortsOfTheAppliance(t *testing.T) {
	const listener = "    listeners: {sync: {protocol: tcp, exposure: {port: 7000}, networks: [lan, vpn]}}\n"
	reserved := Platform{PublicHost: "NAS.test:8443", Ports: []Port{{"VictoriaMetrics", "tcp", 8428}}}
	vpn := map[string]firewallrule.Network{"vpn": {Zone: "nas-net2", ID: 2}}
	for _, tc := range []struct {
		body     string
		platform Platform
		code     string
	}{
		{service(listener), Platform{}, ""},
		{service(listener), Platform{Capabilities: map[string]bool{}, Networks: vpn}, ""},
		{service(listener), Platform{Capabilities: map[string]bool{}}, "network-unknown"},
		{service(listener + "    enabled: false\n"), Platform{Capabilities: map[string]bool{}}, ""},
		{service(listener), Platform{Capabilities: map[string]bool{}, Networks: vpn, Ports: []Port{{"ntfy", "udp", 7000}, {"ntfy", "tcp", 7001}}}, ""},
		{service(listener), Platform{Capabilities: map[string]bool{}, Networks: vpn, Ports: []Port{{"ntfy", "tcp", 7000}}}, "port-reserved"},
		{publicationPair("host", routeOn("127.0.0.1", 8428), "host", ""), reserved, "port-reserved"},
		{publicationPair("host", routeOn("LocalHost.", 8428), "host", ""), reserved, "port-reserved"},
		{publicationPair("host", routeOn("127.1", 8428), "host", ""), reserved, "port-reserved"},
		{publicationPair("host", routeOn("127.0x1", 8428), "host", ""), reserved, "port-reserved"},
		{publicationPair("host", routeOn("nas.test", 8428), "host", ""), reserved, "port-reserved"},
		{publicationPair("host", routeOn("192.0.2.7", 8428), "host", ""), reserved, ""},
		{publicationPair("host", routeOn("::ffff:127.0.0.1", 8428), "host", ""), reserved, "port-reserved"},
		{publicationPair("host", routeOn("printer.lan", 8428), "host", ""), reserved, ""},
		{publicationPair("isolated", routeOn("127.0.0.1", 8428), "host", ""), reserved, ""},
		{service(routeOn("127.0.0.1", 8428)), reserved, ""},
	} {
		parsed, err := Parse([]byte(policyHead + tc.body))
		if err != nil {
			t.Fatal(err)
		}
		var left error
		if _, err := loadTestSchema(t).CompileAvailable(parsed, tc.platform, func(_ string, reason error) bool { left = reason; return true }); err != nil {
			t.Fatal(err)
		}
		var documentErr *DocumentError
		if (errors.As(left, &documentErr) && documentErr.Code != tc.code) || (left == nil) != (tc.code == "") {
			t.Errorf("%+v: %v", tc.platform, left)
		}
	}
}

func loadTestSchema(t *testing.T) *Schema {
	t.Helper()
	file, err := os.Open("../../../schemas/managed-services-v3.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	schema, err := LoadSchema(file)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestWorkloadPathAdmitsOnlyDumpDirectoriesOfTheBackup(t *testing.T) {
	for path, admitted := range map[string]bool{
		"/srv/photos": true, "/var/lib/nas-backup/staging/photos": true,
		"/var/lib/nas-backup/staging/photos/dump": false, "/var/lib/nas-backup/staging/photos-dump": false,
		"/var/lib/nas-backup/staging/other": false, "/var/lib/unlisted": false, "/var/log/workload": false,
		"/var/lib/nas-backup/staging": false, "/var/lib/nas-backup": false, "/var/lib/nas-backup/repository-password": false,
		"/var/lib/nas-backup/staging/../repository-password": false, "/var/lib": false,
		"/var/lib/nas-backup/staging/authentik-database": false, "/var/lib/nas-backup/staging/copyparty-databases": false,
		"/var/lib/nas-backup/staging/vaultwarden-data": false, "/var/lib/nas-backup/staging/monitoring-databases": false,
		"/var/lib/nas-backup/staging/applications.json": false, "/var/lib/nas-backup/staging/control-state.tar.gz": false,
		"/var/lib/nas-backup/staging/recovery-set.json": false, "/var/lib/nas-backup/staging/failures": false,
	} {
		if err := (StoragePaths{}).checkWorkloadPath(path, []string{"photos", "authentik-database", "vaultwarden-data", "failures"}); (err == nil) != admitted {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func TestNativeDumpStagingFollowsResourceNames(t *testing.T) {
	const document = `
schemaVersion: 3
storageResources:
  data:
    path: /srv/db
    stateClass: authoritative
    backup: {enabled: true, consistency: native-dump}
  exports:
    path: /var/lib/nas-backup/staging/ARTIFACT
    stateClass: derived
    capabilities: [write]
services:
  prepare-db:
    name: Prepare database
    workload: {kind: job, schedules: [{calendar: daily}]}
    runtime: {type: oci, image: example}
    storage:
      - {resource: data, mountPath: /data, access: read}
      - {resource: exports, mountPath: /dump, access: write}
`
	schema := loadTestSchema(t)
	for name, ok := range map[string]bool{"exports": true, "data": true, "prepare-db": false, "exports/subdir": false} {
		doc, err := Parse([]byte(strings.Replace(document, "ARTIFACT", name, 1)))
		if err != nil {
			t.Fatal(err)
		}
		_, err = schema.Compile(doc, nil)
		if (err == nil) != ok {
			t.Errorf("artifact %s: %v", name, err)
		}
		doc, err = Parse([]byte(strings.ReplaceAll(strings.Replace(document, "ARTIFACT", name, 1), dumpRoot, "/srv/backup-stage")))
		if err != nil {
			t.Fatal(err)
		}
		_, err = schema.CompileAvailable(doc, Platform{StoragePaths: StoragePaths{BackupStaging: "/srv/backup-stage"}},
			func(string, error) bool { return false })
		if (err == nil) != ok {
			t.Errorf("configured staging, artifact %s: %v", name, err)
		}
	}
}

func TestConfiguredStagingPathIsProtected(t *testing.T) {
	schema := loadTestSchema(t)
	const source = `
schemaVersion: 3
storageResources:
  data: {path: /srv/data, stateClass: authoritative, capabilities: [write]}
services:
  app:
    name: App
    workload: {kind: daemon}
    runtime: {type: oci, image: example}
    storage: [{resource: data, mountPath: /data, access: write}]
`
	inventory := Platform{StoragePaths: StoragePaths{BackupStaging: "/srv/backup-stage"}}
	for path, admitted := range map[string]bool{
		"/srv/data": true, "/srv/backup-stage": false, "/srv": false, "/srv/backup-stage/authentik-database": false,
	} {
		doc, err := Parse([]byte(strings.Replace(source, "/srv/data", path, 1)))
		if err != nil {
			t.Fatal(err)
		}
		_, err = schema.CompileAvailable(doc, inventory, func(string, error) bool { return false })
		if (err == nil) != admitted {
			t.Errorf("path %s: %v", path, err)
		}
	}
}
