package appspec

import (
	"fmt"
	"testing"
)

func TestUserNamespaces(t *testing.T) {
	application := func(id, runtime, rest string) string {
		return fmt.Sprintf("  %s:\n    name: App\n    workload: {kind: daemon}\n    runtime: {type: %s}\n%s", id, runtime, rest)
	}
	const oci, unit = "oci, image: example", "systemd, unit: demo.service"
	for name, test := range map[string]struct{ services, code string }{
		"one range each":                  {application("app-92", oci, "") + application("app-93", oci, ""), ""},
		"names with one range":            {application("app-93", oci, "") + application("app-109", oci, "    enabled: false\n"), "user-namespace-conflict"},
		"one of them with host users":     {application("app-93", oci, "") + application("app-109", oci, "    sandbox: {userNamespace: host}\n"), ""},
		"systemd unit":                    {application("demo", unit, "    sandbox: {userNamespace: private}\n"), "user-namespace"},
		"user outside its range":          {application("demo", "python, entrypoint: {module: app}, uid: 70000", ""), "runtime-identity"},
		"class without effect":            {application("demo", oci, "    sandbox: {addCapabilities: [realtime]}\n"), "capability-grant"},
		"the same class with host users":  {application("demo", oci, "    sandbox: {userNamespace: host, addCapabilities: [realtime]}\n"), ""},
		"class with the source's sandbox": {application("demo", oci, "    sandbox: {mode: inherit, addCapabilities: [own-files]}\n"), ""},
		"low port on the host network":    {application("demo", oci, "    network: {mode: host}\n    listeners: {mail: {protocol: tcp, exposure: {port: 25}}}\n"), "listener-privileged"},
		"low port with host users":        {application("demo", oci, "    network: {mode: host}\n    sandbox: {userNamespace: host}\n    listeners: {mail: {protocol: tcp, exposure: {port: 25}}}\n"), ""},
		"redirected low port":             {application("demo", oci, "    network: {mode: host}\n    listeners: {mail: {protocol: tcp, exposure: {port: 25}, targetPort: 2525}}\n"), ""},
	} {
		if code := compileCode(t, "schemaVersion: 3\nservices:\n"+test.services); code != test.code {
			t.Errorf("%s: %q, want %q", name, code, test.code)
		}
	}
}
