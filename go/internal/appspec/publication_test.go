package appspec

import (
	"encoding/json"
	"strings"
	"testing"
)

func compilePublications(t *testing.T, services string) (routes []struct {
	Service string
	Target  struct {
		Host string
		Port int
	}
}, probes map[string]struct {
	Probes []struct {
		URL, Host string
		Port      int
	}
}) {
	t.Helper()
	parsed, err := Parse([]byte("schemaVersion: 3\nservices:\n" + services))
	if err != nil {
		t.Fatal(err)
	}
	effective, err := loadTestSchema(t).Compile(parsed, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(effective["derived"])
	if err != nil {
		t.Fatal(err)
	}
	var derived struct {
		Routes    json.RawMessage
		Readiness json.RawMessage
	}
	if json.Unmarshal(raw, &derived) != nil || json.Unmarshal(derived.Routes, &routes) != nil || json.Unmarshal(derived.Readiness, &probes) != nil {
		t.Fatalf("derived state is not decodable: %s", raw)
	}
	return routes, probes
}

const publishedApplication = `  NAME:
    name: App
    workload: {kind: daemon}
    runtime: {type: oci, image: example}
    readiness: {probes: [{type: http, url: "http://localhost:8080/up"}, {type: tcp, port: 8080}, {type: tcp, port: 9000}]}
    routes: {web: {target: {type: http, port: 8080}, exposure: {type: path, paths: [/NAME]}, auth: {mode: identity}}}
`

func TestApplicationsShareAContainerPort(t *testing.T) {
	one, two := strings.ReplaceAll(publishedApplication, "NAME", "one"), strings.ReplaceAll(publishedApplication, "NAME", "two")
	alone, _ := compilePublications(t, two)
	routes, probes := compilePublications(t, one+two)
	if len(routes) != 2 || routes[0].Target == routes[1].Target || routes[1].Target != alone[0].Target {
		t.Fatalf("publications are shared or depend on the other applications: %+v, alone %+v", routes, alone)
	}
	for _, route := range routes {
		if !strings.HasPrefix(route.Target.Host, "127.") || route.Target.Port != PublicationPort {
			t.Errorf("publication %+v is not a loopback address on the publication port", route)
		}
		got := probes[route.Service].Probes
		if got[0].URL != "http://"+route.Target.Host+":1000/up" || got[1].Host != route.Target.Host || got[1].Port != PublicationPort ||
			got[2].Host != "127.0.0.1" || got[2].Port != 9000 {
			t.Errorf("probes of %s do not follow its publication: %+v", route.Service, got)
		}
	}
}

func TestProbesOfAListenerStayOnItsHostPort(t *testing.T) {
	application := strings.ReplaceAll(publishedApplication, "NAME", "one") +
		"    listeners: {api: {protocol: tcp, exposure: {start: 8000, end: 8100}}}\n"
	if _, probes := compilePublications(t, application); len(probes) != 0 {
		t.Errorf("probes of a port that a listener exposes were redirected: %+v", probes)
	}
}
