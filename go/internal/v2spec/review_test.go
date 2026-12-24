package v2spec

import (
	"slices"
	"testing"
)

func TestReviewNamesExposureAndPrivilegeOfEveryRuntime(t *testing.T) {
	for name, test := range map[string]struct {
		service string
		kinds   []string
	}{
		"plain container": {"runtime: {type: oci, image: example}\n    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/web]}, auth: {mode: identity}}}", nil},
		"public": {"runtime: {type: oci, image: example}\n    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/web]}, auth: {mode: public}}}",
			[]string{"public-route"}},
		"own login": {"runtime: {type: oci, image: example}\n    routes: {web: {target: {type: http, port: 8080}, exposure: {type: hostname, hostnames: [web.example]}, auth: {mode: upstream}}}",
			[]string{"upstream-route"}},
		"listeners": {"runtime: {type: oci, image: example}\n    listeners: {open: {protocol: udp, exposure: {start: 7000, end: 7010}}, closed: {protocol: tcp, exposure: {port: 7100}, firewall: false}}",
			[]string{"open-port"}},
		"extra rights": {"runtime: {type: oci, image: example}\n    sandbox: {addCapabilities: [own-files], noNewPrivileges: false}\n    resources: {accelerators: [{kind: gpu}]}",
			[]string{"extra-capabilities", "new-privileges", "gpu"}},
		"python on the host network": {"runtime: {type: python, entrypoint: {module: app}}\n    network: {mode: host}", []string{"host-network"}},
		"container without sandbox":  {"runtime: {type: oci, image: example}\n    sandbox: {mode: inherit}", []string{"own-sandbox"}},
		"quadlet":                    {"runtime: {type: quadlet, source: /var/lib/nas-control/apps/demo/app.container}", []string{"own-sandbox"}},
		"compose":                    {"runtime: {type: compose, source: /var/lib/nas-control/apps/demo/compose.yaml}", []string{"own-sandbox"}},
		"systemd":                    {"runtime: {type: systemd, unit: example.service}", []string{"host-unit"}},
		"vm":                         {"runtime: {type: vm, source: /var/lib/nas-control/apps/demo/vm.xml}", []string{"virtual-machine"}},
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
