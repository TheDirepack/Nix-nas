package podman

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func TestPodmanNetworkReferenceModes(t *testing.T) {
	for _, tc := range []struct {
		name, service, policy string
		firewalld             bool
		want, failure         string
	}{
		{"host", `{"runtime":{"type":"oci"}}`, `{"mode":"host"}`, true, "host", ""},
		{"none", `{"runtime":{"type":"oci"}}`, `{"mode":"none"}`, true, "none", ""},
		{"host restricted", `{"runtime":{"type":"oci"}}`, `{"mode":"host","outboundDefault":"deny"}`, true, "",
			`host-network service "app" restrictions are not safely attributable to one workload`},
		{"host lan", `{"runtime":{"type":"oci"}}`, `{"mode":"host","lanAccess":true}`, true, "",
			"restrictions are not safely attributable to one workload"},
		{"none exposed", `{"runtime":{"type":"oci"},"listeners":{"api":{"protocol":"tcp","exposure":{"port":8443}}}}`,
			`{"mode":"none"}`, true, "", `service "app" network=none cannot expose listeners/routes`},
		{"none exception", `{"runtime":{"type":"oci"}}`, `{"mode":"none","allowedHostPorts":[443]}`, true, "",
			`service "app" network=none cannot contain network exceptions`},
		{"isolated container", `{"runtime":{"type":"oci"}}`, `{"mode":"isolated"}`, true, "nas-v2-net-app.network", ""},
		{"isolated vm", `{"runtime":{"type":"vm"}}`, `{"mode":"isolated"}`, true, "",
			`isolated service "app" requires a runtime with a stable V2 bridge`},
		{"isolated session", `{"runtime":{"type":"oci"},"workload":{"kind":"session"}}`, `{"mode":"isolated"}`, true,
			"nas-v2-snet-app.network", ""},
		{"session runtime", `{"runtime":{"type":"quadlet"},"workload":{"kind":"session"}}`, `{"mode":"isolated"}`, true, "",
			`session service "app" requires direct OCI runtime`},
		{"session endpoints", `{"runtime":{"type":"oci"},"workload":{"kind":"session"},"listeners":{"api":{}}}`,
			`{"mode":"isolated"}`, true, "", `session service "app" cannot expose fixed routes/listeners`},
		{"isolated sealed", `{"runtime":{"type":"oci"}}`, `{"mode":"isolated","outboundDefault":"deny"}`, false,
			"nas-v2-net-app.network", ""},
		{"isolated open", `{"runtime":{"type":"oci"}}`, `{"mode":"isolated"}`, false, "",
			`isolated service "app" requires the V2 firewalld policy projection in the same apply transaction`},
		{"unsupported", `{"runtime":{"type":"oci"}}`, `{"mode":"macvlan"}`, true, "", `unsupported network mode "macvlan"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := decoded[appmodel.NetworkService](t, tc.service)
			got, err := podmanNetworkRef("app", service, decoded[appmodel.NetworkPolicy](t, tc.policy), "", tc.firewalld)
			if tc.failure != "" {
				if err == nil || !strings.Contains(err.Error(), tc.failure) {
					t.Fatalf("podmanNetworkRef error = %v, want %q", err, tc.failure)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("podmanNetworkRef = %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

func TestPodmanNetworkUnitsAndVRF(t *testing.T) {
	network := func(vrf, service, policy string) string {
		var state struct {
			Service appmodel.NetworkService
			Policy  appmodel.NetworkPolicy
		}
		if err := json.Unmarshal([]byte(`{"service":`+service+`,"policy":`+policy+`}`), &state); err != nil {
			t.Fatal(err)
		}
		return podmanNetworkUnit("app", "nas-v2-app.service", "nas-v2-app", vrf, state.Service, state.Policy)
	}
	const route, listener, deny = `"routes":{"web":{}}`, `"listeners":{"api":{}}`, `{"outboundDefault":"deny"}`
	for service, want := range map[string]string{
		"{" + route + "}":                  "Internal=false\nOptions=isolate=strict\nDNS=127.200.0.53\nOptions=no_default_route=true\nNetworkDeleteOnStop=true\n",
		"{" + route + "," + listener + "}": "Internal=false\nOptions=isolate=strict\nDNS=127.200.0.53\nNetworkDeleteOnStop=true\n",
	} {
		// Podman publishes no port of an internal network.
		if unit := network("", service, deny); !strings.HasSuffix(unit, want) {
			t.Errorf("network of %s without egress = %q", service, unit)
		}
	}
	unit := network("", "{}", deny)
	if !strings.HasPrefix(unit, "[Unit]\nDescription=Managed Services V2 isolated network for app\nPartOf=nas-v2-app.service\n\n[Network]\n") ||
		!strings.Contains(unit, "InterfaceName="+appmodel.BridgeName("app")+"\n") ||
		!strings.HasSuffix(unit, "Internal=true\nOptions=isolate=strict\nNetworkDeleteOnStop=true\n") ||
		strings.Contains(unit, "vrf=") {
		t.Fatalf("unit without VRF = %q", unit)
	}
	vrf := "nv2vrf" + appmodel.VLANKey("enp1s0", 42)[:7]
	routed := network(vrf, "{"+route+"}", "{}")
	if !strings.Contains(routed, "Internal=false\nOptions=isolate=strict\nOptions=vrf="+vrf+"\nNetworkDeleteOnStop=true\n") {
		t.Fatalf("unit with VRF = %q", routed)
	}
}

func TestPodmanNetworkReferenceDefaultAndNone(t *testing.T) {
	effective := appmodel.Network{}
	service := appmodel.NetworkService{}
	policy, err := effective.Policy(service)
	if err != nil || policy.EffectiveMode() != "host" || policy.DefaultEgress() != "allow" || !policy.ExternallyRoutable() {
		t.Fatalf("default policy = %+v (%v)", policy, err)
	}
	for _, mode := range []string{"host", "none"} {
		policy.Mode = mode
		if got, err := podmanNetworkRef("demo", service, policy, "", false); err != nil || got != mode {
			t.Errorf("network reference for %s = %q (%v)", mode, got, err)
		}
	}
	service.Listeners = map[string]appmodel.Listener{"demo": {}}
	if _, err := podmanNetworkRef("demo", service, policy, "", false); err == nil {
		t.Error("network=none accepted a listener")
	}
	if got, err := appmodel.VRF(appmodel.NetworkPolicy{}); err != nil || got != "" {
		t.Errorf("unset VLAN returned %q (%v)", got, err)
	}
}

func decoded[T any](t *testing.T, raw string) (value T) {
	t.Helper()
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatal(raw, err)
	}
	return value
}

func TestOnlyARunningSignInNeedsTheFirewall(t *testing.T) {
	network := decoded[appmodel.Network](t, `{"services":{"app":{"runtime":{"type":"compose"}}},"derived":{"signIns":{"app":{"isolated":true}}}}`)
	if _, err := ProjectNetworks(network, false); err == nil {
		t.Error("the sign-in network exists without a firewall")
	}
	network.Services["app"] = appmodel.NetworkService{Enabled: new(bool), Runtime: network.Services["app"].Runtime}
	if units, err := ProjectNetworks(network, false); err != nil || len(units) != 0 {
		t.Errorf("an application that is left out: %v, %v", units, err)
	}
}

func TestOnlyTheContainerWithTheSignInReachesAuthentik(t *testing.T) {
	network := decoded[appmodel.Network](t, `{"services":{"app":{"runtime":{"type":"compose"}}},"derived":{"signIns":{
		"app":{"container":true,"isolated":true,"host":"nas.test:8443","target":"web"},"unit":{}}}}`)
	lines, err := signInLines(network, "app", "web")
	if err != nil || !slices.Contains(lines, "AddHost=nas.test:"+appmodel.SignInAddress) {
		t.Errorf("signInLines = %q, %v", lines, err)
	}
	for _, other := range [][2]string{{"app", "db"}, {"unit", ""}, {"absent", ""}} {
		if lines, err := signInLines(network, other[0], other[1]); err != nil || lines != nil {
			t.Errorf("%v joins the network of the sign-in: %q, %v", other, lines, err)
		}
	}
	_, err = projectComposeSource(t, "services: {web: {image: web, extra_hosts: [\"db;NAS.test:10.0.0.1\"]}}", func(project *ComposeProject) {
		project.Network.Derived = network.Derived
	})
	requireRefusal(t, err, "extra_hosts of the source names nas.test")
	signIn := network.Derived.SignIns["app"]
	signIn.Host = ""
	network.Derived.SignIns["app"] = signIn
	if _, err := signInLines(network, "app", "web"); err == nil {
		t.Error("a container starts without the name of the NAS")
	}

	ldapNetwork := decoded[appmodel.Network](t, `{"services":{"app":{"runtime":{"type":"oci"}}},"derived":{"signIns":{
		"app":{"sso":"ldap","container":true,"isolated":true}}}}`)
	lines, err = signInLines(ldapNetwork, "app", "")
	if err != nil || !slices.Equal(lines, []string{"Network=" + appmodel.SignInUnit}) {
		t.Errorf("ldap signInLines = %q, %v", lines, err)
	}
}
