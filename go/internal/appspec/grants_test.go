package appspec

import (
	"strings"
	"testing"
)

func TestGrants(t *testing.T) {
	const tool = "  tool:\n    name: Tool\n    enabled: false\n    workload: {kind: daemon}\n    runtime: {type: oci, image: example}\n"
	const desk = "  desk:\n    name: Desk\n    workload: {kind: daemon}\n    runtime: {type: oci, image: example}\n"
	const create = "    grants: {create: [{template: tool}]}\n"
	const use = "    grants: {use: [{service: tool, actions: [inspect, start]}]}\n"
	compose := func(application string) string {
		id := strings.TrimSpace(application[:strings.Index(application, ":")])
		return strings.Replace(application, "oci, image: example", "compose, source: /var/lib/nas-control/apps/"+id+"/compose.yaml", 1)
	}
	for name, test := range map[string]struct{ services, code string }{
		"template that is off":        {tool + desk + create, ""},
		"usage":                       {tool + desk + use, ""},
		"creator that is gone":        {tool + "    creator: gone\n    template: gone\n", ""},
		"own creator":                 {tool + "    creator: tool\n", "grant-self"},
		"itself":                      {tool + "    grants: {create: [{template: tool}]}\n", "grant-self"},
		"missing template":            {desk + create, "missing-reference"},
		"missing service":             {desk + use, "missing-reference"},
		"twice":                       {tool + desk + "    grants: {create: [{template: tool}, {template: tool}]}\n", "grant-duplicate"},
		"template with other runtime": {compose(tool) + desk + create, "grant-template"},
		"caller on the host network":  {tool + desk + "    network: {mode: host}\n" + create, "grant-network"},
		"session":                     {tool + strings.Replace(desk, "kind: daemon", "kind: session", 1) + use, "grant-network"},
		"Compose without container":   {tool + compose(desk) + create, "compose-target"},
	} {
		if code := compileCode(t, "schemaVersion: 3\nservices:\n"+test.services); code != test.code {
			t.Errorf("%s: %q, want %q", name, code, test.code)
		}
	}
}
