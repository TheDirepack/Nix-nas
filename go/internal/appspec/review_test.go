package appspec

import (
	"slices"
	"strings"
	"testing"
)

func TestReviewNamesExposureAndPrivilegeOfEveryRuntime(t *testing.T) {
	for name, test := range map[string]struct {
		service string
		kinds   []string
	}{
		"plain container": {"runtime: {type: oci, image: example}\n    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/web]}, auth: {mode: identity}}}", []string{"internet"}},
		"public": {"runtime: {type: oci, image: example}\n    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/web]}, auth: {mode: public}}}",
			[]string{"public-route", "internet"}},
		"own login": {"runtime: {type: oci, image: example}\n    routes: {web: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [web.example]}, auth: {mode: upstream}}}",
			[]string{"upstream-route", "internet"}},
		"listeners": {"runtime: {type: oci, image: example}\n    listeners: {open: {protocol: udp, exposure: {start: 7000, end: 7010}}, closed: {protocol: tcp, exposure: {port: 7100}, firewall: false}}",
			[]string{"open-port", "internet"}},
		"other networks": {"runtime: {type: oci, image: example}\n    listeners: {sync: {protocol: tcp, exposure: {port: 7000}, networks: [vpn]}}\n    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/web]}, auth: {mode: identity}, networks: [lan, vpn]}}",
			[]string{"network", "network", "internet"}},
		"extra rights": {"runtime: {type: oci, image: example}\n    sandbox: {addCapabilities: [own-files], noNewPrivileges: false}\n    resources: {accelerators: [{kind: gpu}]}",
			[]string{"internet", "extra-capabilities", "new-privileges", "gpu"}},
		"python on the host network": {"runtime: {type: python, entrypoint: {module: app}}\n    network: {mode: host}", []string{"host-network"}},
		"sealed network":             {"runtime: {type: oci, image: example}\n    network: {outboundDefault: deny}", nil},
		"open network": {"runtime: {type: oci, image: example}\n    network: {outboundDefault: deny, lanAccess: true, allowedHostPorts: [8080], allowedEgress: [{cidr: 192.0.2.0/24, ports: [443]}]}",
			[]string{"lan-access", "allowed-address", "host-port"}},
		"host users":                {"runtime: {type: oci, image: example}\n    sandbox: {userNamespace: host}", []string{"host-users", "internet"}},
		"container without sandbox": {"runtime: {type: oci, image: example}\n    sandbox: {mode: inherit}", []string{"own-sandbox", "internet"}},
		"quadlet":                   {"runtime: {type: quadlet, source: /var/lib/nas-control/apps/demo/app.container}", []string{"own-sandbox", "internet"}},
		"compose":                   {"runtime: {type: compose, source: /var/lib/nas-control/apps/demo/compose.yaml}", []string{"own-sandbox", "internet"}},
		"systemd":                   {"runtime: {type: systemd, unit: example.service}", []string{"host-unit"}},
		"vm":                        {"runtime: {type: vm, source: /var/lib/nas-control/apps/demo/vm.xml}", []string{"virtual-machine"}},
	} {
		t.Run(name, func(t *testing.T) {
			document, err := Parse([]byte("schemaVersion: 3\nservices:\n  demo:\n    name: Demo\n    workload: {kind: daemon}\n    " + test.service + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			effective, err := loadTestSchema(t).Compile(document, nil)
			if err != nil {
				t.Fatal(err)
			}
			var kinds []string
			for _, fact := range Review(effective) {
				kinds = append(kinds, fact["kind"])
			}
			if !slices.Equal(kinds, test.kinds) {
				t.Fatalf("got %v, want %v", kinds, test.kinds)
			}
		})
	}
}

func TestReviewShowsSocketHeadersAndWritableStorage(t *testing.T) {
	doc, err := Parse([]byte(`
schemaVersion: 3
storageResources:
  data: {path: /srv/data, stateClass: authoritative, capabilities: [read, write]}
services:
  unit:
    name: Unit
    workload: {kind: daemon}
    runtime: {type: systemd, unit: copyparty.service}
    routes:
      web:
        target: {type: unix-http, socket: /run/copyparty/http.sock}
        exposure: {type: path, paths: [/files]}
        auth: {mode: upstream}
        proxy:
          requestHeaders: {Authorization: secret-value}
          responseHeaders: {X-Custom: another-secret-value}
  container:
    name: Container
    workload: {kind: daemon}
    runtime: {type: oci, image: example}
    sandbox: {readOnlyRoot: false}
    storage: [{resource: data, mountPath: /data, access: write}]
    updates: {automatic: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	effective, err := loadTestSchema(t).Compile(doc, nil)
	if err != nil {
		t.Fatal(err)
	}
	facts := map[string]string{}
	for _, fact := range Review(effective) {
		facts[fact["kind"]] = fact["text"]
		if strings.Contains(fact["text"], "secret-value") {
			t.Fatalf("review exposed a header value: %v", fact)
		}
	}
	for kind, want := range map[string]string{
		"unix-http": "/run/copyparty/http.sock", "request-headers": "Authorization", "response-headers": "X-Custom",
		"writable-root": "root filesystem", "writable-storage": "/data", "automatic-updates": "automatically",
	} {
		if !strings.Contains(facts[kind], want) {
			t.Errorf("%s: got %q, want %q", kind, facts[kind], want)
		}
	}
}
