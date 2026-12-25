package firewalld

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
)

func TestNetworkCIDRParsing(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"10.1.2.3/8", "10.0.0.0/8"},
		{"8.8.8.8", "8.8.8.8/32"},
		{"0.0.0.0/0", "0.0.0.0/0"},
		{"2001:db8::/32", "2001:db8::/32"},
		{"::1", "::1/128"},
	} {
		prefix, err := parseNetworkCIDR(tc.raw)
		if err != nil || prefix.String() != tc.want {
			t.Errorf("parseNetworkCIDR(%q) = %v (%v), want %s", tc.raw, prefix, err, tc.want)
		}
	}
	for _, raw := range []string{"", "nonsense", "10.0.0.0/33", "10.0.0.0/104", "10.0.0.0/",
		"10.0.0.0/0.255.0.255", "10.0.0.0/255.0.0.0", "10.0.0.0/0.0.0.0", "fe80::1%eth0", "10.0.0.0/255.0.0.0.0", "2001:db8::/129"} {
		if _, err := parseNetworkCIDR(raw); err == nil {
			t.Errorf("parseNetworkCIDR(%q) accepted an invalid CIDR", raw)
		}
	}
}

func TestNetworkEgressRules(t *testing.T) {
	rules, err := egressRules(appmodel.NetworkPolicy{})
	if err != nil || rules == nil || len(rules) != 0 {
		t.Fatalf("absent egress rules = %v (%v)", rules, err)
	}
	rules, err = egressRules(decoded[appmodel.NetworkPolicy](t, `{"allowedEgress":[{"cidr":"10.0.0.0/8"},{"cidr":"2001:db8::/32"}]}`))
	if err != nil || !slices.EqualFunc(rules, []map[string]string{
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8"},
		{"action": "accept", "family": "ipv6", "destination": "2001:db8::/32"},
	}, maps.Equal) {
		t.Fatalf("destination rules = %v (%v)", rules, err)
	}
	rules, err = egressRules(decoded[appmodel.NetworkPolicy](t, `{"allowedEgress":[{"cidr":"10.0.0.0/8","ports":[443,80,443]}]}`))
	want := []map[string]string{
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "80", "protocol": "tcp"},
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "80", "protocol": "udp"},
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "443", "protocol": "tcp"},
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "443", "protocol": "udp"},
	}
	if err != nil || !slices.EqualFunc(rules, want, maps.Equal) {
		t.Fatalf("destination port rules = %v (%v)", rules, err)
	}
	for _, tc := range []struct{ policy, want string }{
		{`{"allowedEgress":[{"cidr":"10.0.0.0/8","ports":[0]}]}`, "allowedEgress ports are invalid"},
		{`{"allowedEgress":[{"cidr":"10.0.0.0/8","ports":[65536]}]}`, "allowedEgress ports are invalid"},
		{`{"allowedEgress":[{"cidr":"10.0.0.0/8","ports":[-1]}]}`, "allowedEgress ports are invalid"},
		{`{"allowedEgress":[{"cidr":"10.0.0.0/-8"}]}`, `invalid allowedEgress CIDR "10.0.0.0/-8"`},
	} {
		if _, err := egressRules(decoded[appmodel.NetworkPolicy](t, tc.policy)); err == nil || err.Error() != tc.want {
			t.Errorf("egressRules(%s) error = %v, want %q", tc.policy, err, tc.want)
		}
	}
	if got := uniquePorts([]int{443, 80, 443, 80, 65535}); !slices.Equal(got, []int{80, 443, 65535}) {
		t.Errorf("uniquePorts = %v", got)
	}
}

func TestNetworkListenerFirewallEntries(t *testing.T) {
	for _, tc := range []struct {
		raw, want string
		port      string
	}{
		{`{"protocol":"tcp","exposure":{"port":8443}}`, "", "8443"},
		{`{"protocol":"udp","exposure":{"start":30000,"end":30002}}`, "", "30000-30002"},
		{`{"protocol":"tcp","exposure":{"port":8443},"targetPort":8443}`, "", "8443"},
		{`{"protocol":"sctp","exposure":{"port":8443}}`, "compiled listener exposure or protocol is invalid", ""},
		{`{"protocol":"tcp"}`, "compiled listener exposure or protocol is invalid", ""},
		{`{"protocol":"tcp","exposure":{"start":30002,"end":30000}}`, "compiled listener exposure or protocol is invalid", ""},
		{`{"protocol":"tcp","exposure":{"port":70000}}`, "compiled listener exposure or protocol is invalid", ""},
		{`{"protocol":"tcp","exposure":{"start":1,"end":70000}}`, "compiled listener exposure or protocol is invalid", ""},
	} {
		listener := decoded[appmodel.NetworkService](t, `{"listeners":{"web":`+tc.raw+`}}`).Listeners["web"]
		port, err := listener.Port()
		if tc.want != "" {
			if err == nil || err.Error() != tc.want {
				t.Errorf("%s port error = %v, want %q", tc.raw, err, tc.want)
			}
			continue
		}
		if err != nil || port != tc.port {
			t.Errorf("%s port = %q (%v), want %q", tc.raw, port, err, tc.port)
		}
	}
	service := decoded[appmodel.NetworkService](t, `{"listeners":{
      "site":{"protocol":"tcp","exposure":{"port":8443}},
      "remap":{"protocol":"tcp","exposure":{"port":8444},"targetPort":8443},
      "identity":{"protocol":"tcp","exposure":{"port":8443},"targetPort":8443},
      "range":{"protocol":"udp","exposure":{"start":30000,"end":30002}},
      "private":{"protocol":"tcp","exposure":{"port":9000},"firewall":false},
      "duplicate":{"protocol":"tcp","exposure":{"port":8443}}}}`)
	ports, forwards, err := firewallListeners(service, appmodel.LAN, true)
	wantPorts := [][2]string{{"30000-30002", "udp"}, {"8443", "tcp"}}
	if err != nil || !slices.Equal(ports, wantPorts) || !slices.Equal(forwards, [][3]string{{"8444", "tcp", "8443"}}) {
		t.Fatalf("host listeners = %v %v (%v)", ports, forwards, err)
	}
	isolated := decoded[appmodel.NetworkService](t, `{"listeners":{
      "site":{"protocol":"tcp","exposure":{"port":8022},"targetPort":22},
      "range":{"protocol":"udp","exposure":{"start":30000,"end":30002}},
      "private":{"protocol":"tcp","exposure":{"port":9000},"firewall":false},
      "duplicate":{"protocol":"tcp","exposure":{"port":8443}}}}`)
	ports, _, err = firewallListeners(isolated, appmodel.LAN, false)
	if err != nil || !slices.Equal(ports, [][2]string{{"22", "tcp"}, {"30000-30002", "udp"}, {"8443", "tcp"}}) {
		t.Fatalf("isolated listeners = %v (%v)", ports, err)
	}
	for _, raw := range []string{`{"protocol":"sctp","exposure":{"port":8443}}`, `{"protocol":"tcp"}`} {
		broken := decoded[appmodel.NetworkService](t, `{"listeners":{"site":`+raw+`}}`)
		for _, host := range []bool{true, false} {
			if _, _, err := firewallListeners(broken, appmodel.LAN, host); err == nil ||
				err.Error() != "compiled listener exposure or protocol is invalid" {
				t.Errorf("%s firewallListeners(%v) error = %v", raw, host, err)
			}
		}
	}
	for _, tc := range []struct{ raw, want string }{
		{`{"protocol":"tcp","exposure":{"start":30000,"end":30002},"targetPort":8443}`,
			"listener targetPort is valid only with a single exposed port"},
		{`{"protocol":"tcp","exposure":{"port":8444},"targetPort":0}`, "listener targetPort is invalid"},
		{`{"protocol":"tcp","exposure":{"port":8444},"targetPort":70000}`, "listener targetPort is invalid"},
	} {
		for _, host := range []bool{true, false} {
			remap := decoded[appmodel.NetworkService](t, `{"listeners":{"remap":`+tc.raw+`}}`)
			if _, _, err := firewallListeners(remap, appmodel.LAN, host); err == nil || err.Error() != tc.want {
				t.Errorf("%s firewallListeners(%v) error = %v, want %q", tc.raw, host, err, tc.want)
			}
		}
	}
	remap := decoded[appmodel.NetworkService](t, `{"listeners":{"remap":{"protocol":"tcp","exposure":{"port":8022},"targetPort":22}}}`)
	if _, _, err := firewallListeners(remap, appmodel.LAN, true); err == nil ||
		err.Error() != "listener targetPort 22/tcp belongs to the appliance management plane" {
		t.Errorf("a host listener redirected to a management port: %v", err)
	}
}

func TestNetworkRouteFirewallPorts(t *testing.T) {
	service := decoded[appmodel.NetworkService](t, `{"listeners":{
      "site":{"protocol":"tcp","exposure":{"port":9443},"targetPort":8443,"firewall":false},
      "udp":{"protocol":"udp","exposure":{"port":9000}}},
    "routes":{
      "web":{"target":{"type":"http","host":"127.0.0.1","port":9443}},
      "metrics":{"target":{"type":"https","host":"::1","port":9443}},
      "dns":{"target":{"type":"http","host":"127.0.0.1","port":9000}}}}`)
	ports, err := firewallRoutes(service)
	if err != nil || !slices.Equal(ports, [][2]string{{"9000", "tcp"}, {"9443", "tcp"}}) {
		t.Fatalf("route ports = %v (%v)", ports, err)
	}
	for _, tc := range []struct{ raw, want string }{
		{`{"routes":{"web":{"target":{"type":"unix-http","socket":"/run/app.sock"}}}}`, `isolated container route "web" cannot use a host Unix-socket target`},
		{`{"routes":{"web":{"target":{"type":"http","host":"127.0.0.1","port":0}}}}`, `compiled route "web" is missing a TCP port`},
		{`{"routes":{"web":{"target":{"type":"http","host":"127.0.0.1","port":70000}}}}`, `compiled route "web" is missing a TCP port`},
	} {
		broken := decoded[appmodel.NetworkService](t, tc.raw)
		if _, err := firewallRoutes(broken); err == nil || err.Error() != tc.want {
			t.Errorf("%s routes error = %v, want %q", tc.raw, err, tc.want)
		}
	}
}

func TestFirewallProjectionStructureAndIsolation(t *testing.T) {
	projection := Projection{objects: map[string]any{}, owners: []Owner{}}
	if err := projection.add("app", "policies/a", 1); err != nil {
		t.Fatal(err)
	}
	if err := projection.add("web", "policies/a", 2); err == nil || err.Error() != `duplicate generated firewalld target "policies/a"` {
		t.Fatalf("duplicate add error = %v", err)
	}
	policy := projectedPolicy("nv2h", "DROP", -50, "nv2z", "HOST")
	if policy.Kind != "policy" || policy.Name != "nv2h" || policy.Ports == nil || policy.ForwardPorts == nil ||
		policy.RichRules == nil || len(policy.Ports) != 0 {
		t.Fatalf("projected policy = %+v", policy)
	}
	if err := projection.addPolicy("app", policy); err != nil {
		t.Fatal(err)
	}
	if _, ok := projection.objects["policies/nv2h"]; !ok || !slices.Contains(projection.owners, Owner{"app", "policies/nv2h"}) {
		t.Fatalf("addPolicy result = %+v %+v", projection.objects, projection.owners)
	}
	projection.objects["zones/z"] = map[string]string{"kind": "zone", "name": "z"}
	projection.owners = append(projection.owners, Owner{"web", "zones/z"})
	manifest := projection.Manifest()
	emitted, ok := manifest.Objects[1].(policyObject)
	emittedZone, zoneOK := manifest.Objects[2].(map[string]string)
	if manifest.Objects[0] != 1 || !ok || emitted.Name != policy.Name || emitted.Target != policy.Target ||
		emitted.Priority != policy.Priority || emitted.Ingress != policy.Ingress || emitted.Egress != policy.Egress ||
		!zoneOK || emittedZone["kind"] != "zone" ||
		!slices.Equal(manifest.Owners, []Owner{{"app", "policies/a"}, {"app", "policies/nv2h"}, {"web", "zones/z"}}) {
		t.Fatalf("projection output = %+v", manifest)
	}

	service := decoded[appmodel.NetworkService](t, `{"enabled":true,"managed":true,"runtime":{"type":"oci"},"workload":{"kind":"daemon"}}`)
	sealed := decoded[appmodel.NetworkPolicy](t, `{"mode":"isolated","outboundDefault":"deny"}`)
	sealedProjection := Projection{objects: map[string]any{}, owners: []Owner{}}
	if err := sealedProjection.serveIsolated("app", "public", service, sealed); err != nil {
		t.Fatal(err)
	}
	if len(sealedProjection.objects) != 3 {
		t.Fatalf("sealed isolated objects = %v", slices.Sorted(maps.Keys(sealedProjection.objects)))
	}
	for _, name := range []string{objectName("h", "app"), objectName("w", "app")} {
		if _, ok := sealedProjection.objects["policies/"+name]; !ok {
			t.Fatalf("sealed isolated projection missing %s", name)
		}
	}
	want := Projection{objects: map[string]any{}, owners: []Owner{}}
	if err := want.serveIsolated("app", "public", decoded[appmodel.NetworkService](t, `{"managed":false,"runtime":{"type":"oci"}}`), sealed); err == nil ||
		err.Error() != `unmanaged isolated service "app" has no V2-owned bridge to receive firewalld policy` {
		t.Fatalf("unmanaged error = %v", err)
	}
	if err := want.serveIsolated("app", "public", decoded[appmodel.NetworkService](t, `{"runtime":{"type":"vm"}}`), sealed); err == nil ||
		err.Error() != `isolated service "app" requires a runtime with a stable V2 bridge` {
		t.Fatalf("runtime error = %v", err)
	}
	open := decoded[appmodel.NetworkPolicy](t, `{"mode":"isolated"}`)
	openProjection := Projection{objects: map[string]any{}, owners: []Owner{}}
	if err := openProjection.serveIsolated("app", "public", service, open); err != nil {
		t.Fatal(err)
	}
	outbound := openProjection.objects["policies/"+objectName("w", "app")].(policyObject)
	if outbound.Target != "ACCEPT" || outbound.Egress != "ANY" || len(outbound.RichRules) != len(firewallrule.LocalBlocks())+1 ||
		slices.ContainsFunc(outbound.RichRules, func(rule map[string]string) bool { return rule["action"] != "drop" }) {
		t.Fatalf("default outbound policy = %+v", outbound)
	}
	ports := decoded[appmodel.NetworkPolicy](t, `{"mode":"isolated","allowedHostPorts":[70000]}`)
	if err := want.serveIsolated("app", "public", service, ports); err == nil ||
		err.Error() != "allowedHostPorts values are invalid" {
		t.Fatalf("host port error = %v", err)
	}
	// Generated names are unique per service, so these clashes only guard the
	// boundary where a stale object is already registered under the same name.
	zoneClash := Projection{
		objects: map[string]any{"zones/" + objectName("z", "app"): map[string]string{}}, owners: []Owner{},
	}
	if err := zoneClash.serveIsolated("app", "public", service, sealed); err == nil ||
		!strings.Contains(err.Error(), "duplicate generated firewalld target") {
		t.Fatalf("zone clash error = %v", err)
	}
	policyClash := Projection{
		objects: map[string]any{"policies/" + objectName("h", "app"): policyObject{}}, owners: []Owner{},
	}
	if err := policyClash.serveIsolated("app", "public", service, sealed); err == nil ||
		!strings.Contains(err.Error(), "duplicate generated firewalld target") {
		t.Fatalf("policy clash error = %v", err)
	}
}

func TestFirewallApplicationProjectionModes(t *testing.T) {
	aggregate := func(effective string) *Projection {
		projection := Projection{objects: map[string]any{}, owners: []Owner{}}
		if err := projection.AddApplications(decoded[appmodel.Network](t, effective), "public"); err != nil {
			t.Fatal(err)
		}
		return &projection
	}
	projection := aggregate(`{"services":{
      "one":{"enabled":true,"managed":true,"network":{"mode":"host"},"runtime":{"type":"oci"},
        "listeners":{"site":{"protocol":"tcp","exposure":{"port":8443}}}},
      "two":{"enabled":true,"managed":true,"network":{"mode":"host"},"runtime":{"type":"oci"},
        "listeners":{"admin":{"protocol":"tcp","exposure":{"port":8444},"targetPort":8443}}},
      "three":{"enabled":true,"managed":true,"network":{"mode":"host"},"runtime":{"type":"oci"},
        "listeners":{"range":{"protocol":"udp","exposure":{"start":30000,"end":30001}},
          "legacy":{"protocol":"udp","exposure":{"port":137},"targetPort":10137},
          "off":{"firewall":false}}},
      "still":{"enabled":true,"managed":true,"network":{"mode":"none"}}}}`)
	name := objectName("i", ":host-listeners")
	host, ok := projection.objects["policies/"+name].(policyObject)
	if !ok || host.Ingress != "public" || host.Egress != "HOST" || host.Priority != -50 ||
		!slices.Equal(host.Ports, [][2]string{{"30000-30001", "udp"}, {"8443", "tcp"}}) ||
		!slices.Equal(host.ForwardPorts, [][3]string{{"137", "udp", "10137"}, {"8444", "tcp", "8443"}}) {
		t.Fatalf("aggregate host policy = %+v", host)
	}
	if !slices.Equal(projection.owners, []Owner{{"one", "policies/" + name}, {"three", "policies/" + name},
		{"two", "policies/" + name}}) {
		t.Fatalf("aggregate owners = %+v", projection.owners)
	}
	if len(aggregate(`{"services":{"off":{"enabled":false,"network":{"mode":"host"},"listeners":{"site":{}}}}}`).objects) != 0 {
		t.Fatal("disabled service reached the projection")
	}
	if len(aggregate(`{"services":{"app":{"network":{"mode":"none"}}}}`).objects) != 0 {
		t.Fatal("unowned host listener policy was emitted")
	}
	for _, tc := range []struct{ effective, want string }{
		{`{"services":{"app":{"network":{"mode":"none"},"listeners":{"site":{"protocol":"tcp","exposure":{"port":8443}}}}}}`,
			`network=none service "app" cannot expose listeners`},
		{`{"services":{"app":{"network":{"mode":"host"},"listeners":{"site":{"protocol":"sctp","exposure":{"port":8443}}}}}}`,
			"compiled listener exposure or protocol is invalid"},
		{`{"services":{"web":{"network":{"mode":"host"},"listeners":{"site":{"protocol":"udp"}}}}}`,
			"compiled listener exposure or protocol is invalid"},
		{`{"services":{"app":{"network":{"mode":"macvlan"}}}}`, `unsupported network mode "macvlan"`},
		{`{"services":{"app":{"networkProfile":"lost","network":{"mode":"isolated"}}}}`, "compiled network profile is missing"},
	} {
		broken := Projection{objects: map[string]any{}, owners: []Owner{}}
		err := broken.AddApplications(decoded[appmodel.Network](t, tc.effective), "public")
		if err == nil || err.Error() != tc.want {
			t.Errorf("serveApplications(%s) error = %v, want %q", tc.effective, err, tc.want)
		}
	}
}

func TestFirewallObjectNamesFollowNativeConvention(t *testing.T) {
	pattern := regexp.MustCompile(`^nv2[zhwrim][0-9a-f]{12}$`)
	for _, object := range [][2]string{{"z", "app"}, {"h", "app"}, {"w", "app"}, {"r", "app"},
		{"i", "app"}, {"i", ":host-listeners"}, {"m", "remote-admin"}} {
		kind, id := object[0], object[1]
		name := objectName(kind, id)
		if !pattern.MatchString(name) {
			t.Errorf("firewallName(%q, %q) = %q", kind, id, name)
		}
		if want := networkNameExpectation(kind, id); name != want {
			t.Errorf("firewallName(%q, %q) = %q, want %q", kind, id, name, want)
		}
	}
	if objectName("h", "app") == objectName("h", "web") {
		t.Error("distinct services share a host policy name")
	}
	bridge := regexp.MustCompile(`^nv2[0-9a-f]{11}$`)
	if !bridge.MatchString(appmodel.BridgeName("app")) || appmodel.BridgeName("app") != "nv2"+fmt.Sprintf("%x", sha256.Sum256([]byte("app")))[:11] {
		t.Errorf("bridgeName(app) = %q", appmodel.BridgeName("app"))
	}
}

func TestUniquePortsPreservesInput(t *testing.T) {
	for _, ports := range [][]int{nil, {}, {443, 80, 443, 80, 65535}, {7, 7, 7}, {443, 80}} {
		original := slices.Clone(ports)
		want := slices.Clone(ports)
		slices.Sort(want)
		want = slices.Compact(want)
		got := uniquePorts(ports)
		if !slices.Equal(got, want) || (got == nil) != (want == nil) {
			t.Fatalf("uniquePorts(%v) = %#v, want %#v", ports, got, want)
		}
		if len(got) > 0 {
			got[0] = -1
		}
		if !slices.Equal(ports, original) {
			t.Fatal("uniquePorts changed its input or returned shared storage")
		}
	}
}

func decoded[T any](t *testing.T, raw string) (value T) {
	t.Helper()
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatal(raw, err)
	}
	return value
}

func networkNameExpectation(kind, id string) string {
	return "nv2" + kind + fmt.Sprintf("%x", sha256.Sum256([]byte(id)))[:12]
}
