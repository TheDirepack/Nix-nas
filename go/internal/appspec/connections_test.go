package appspec

import (
	"strings"
	"testing"
)

func TestConnections(t *testing.T) {
	const tool = "  tool:\n    name: Tool\n    workload: {kind: daemon}\n    runtime: {type: oci, image: example}\n    interfaces: {api: {protocol: tcp, port: 8080}}\n"
	const desk = "  desk:\n    name: Desk\n    workload: {kind: daemon}\n    runtime: {type: oci, image: example}\n"
	const connect = "    connections: [{service: tool, interface: api}]\n"
	off := func(application string) string { return application + "    enabled: false\n" }
	for name, test := range map[string]struct{ services, code string }{
		"allowed":                    {tool + desk + connect, ""},
		"both directions":            {tool + "    connections: [{service: desk, interface: api}]\n" + desk + "    interfaces: {api: {protocol: tcp, port: 8080}}\n" + connect, ""},
		"itself":                     {tool + connect, "connection-self"},
		"twice":                      {tool + desk + "    connections: [{service: tool, interface: api}, {service: tool, interface: api}]\n", "connection-duplicate"},
		"removed application":        {desk + connect, "missing-reference"},
		"removed while off":          {off(desk + connect), "missing-reference"},
		"renamed interface":          {strings.Replace(tool, "api:", "http:", 1) + desk + connect, "missing-reference"},
		"disabled application":       {off(tool) + desk + connect, "connection-disabled"},
		"both disabled":              {off(tool) + off(desk+connect), ""},
		"caller on the host network": {tool + desk + "    network: {mode: host}\n" + connect, "connection-network"},
		"target on the host network": {tool + "    network: {mode: host}\n" + desk, "connection-network"},
		"systemd caller":             {tool + strings.Replace(desk, "oci, image: example", "systemd, unit: desk.service", 1) + connect, "connection-network"},
		"session":                    {tool + strings.Replace(desk, "kind: daemon", "kind: session", 1) + connect, "connection-network"},
		"tagged network":             {tool + desk + "    network: {mode: isolated, vlanId: 3}\n" + connect, "connection-network"},
		"Compose without container":  {tool + strings.Replace(desk, "oci, image: example", "compose, source: /var/lib/nas-control/apps/desk/compose.yaml", 1) + connect, "compose-target"},
		"name too long for DNS":      {strings.ReplaceAll(tool, "tool:", strings.Repeat("t", 64)+":"), "interface-name"},
	} {
		if code := compileCode(t, "schemaVersion: 3\nservices:\n"+test.services); code != test.code {
			t.Errorf("%s: %q, want %q", name, code, test.code)
		}
	}
}
