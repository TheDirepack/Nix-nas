package appmodel

import (
	"encoding/json"
	"slices"
	"testing"
)

func decoded[T any](t *testing.T, raw string) (value T) {
	t.Helper()
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatal(raw, err)
	}
	return value
}

func TestNetworkPolicyExposureAndIsolation(t *testing.T) {
	sealed := NetworkService{}
	exposed := decoded[NetworkService](t, `{"listeners":{"api":{}}}`)
	routed := decoded[NetworkService](t, `{"routes":{"web":{}}}`)
	for _, tc := range []struct {
		name, policy string
		service      NetworkService
		routable     bool
		isolation    bool
	}{
		{"defaults", `{}`, sealed, true, true},
		{"denied", `{"mode":"isolated","outboundDefault":"deny"}`, sealed, false, false},
		{"denied with listener", `{"mode":"isolated","outboundDefault":"deny"}`, exposed, false, true},
		{"denied with route", `{"mode":"isolated","outboundDefault":"deny"}`, routed, false, true},
		{"denied with lan", `{"mode":"isolated","outboundDefault":"deny","lanAccess":true}`, sealed, true, true},
		{"denied with egress", `{"mode":"isolated","outboundDefault":"deny","allowedEgress":[{"cidr":"10.0.0.0/8"}]}`, sealed, true, true},
		{"denied with host ports", `{"mode":"isolated","outboundDefault":"deny","allowedHostPorts":[443]}`, sealed, false, true},
		{"open host policy", `{"mode":"host"}`, exposed, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := decoded[NetworkPolicy](t, tc.policy)
			if got := policy.ExternallyRoutable(); got != tc.routable {
				t.Errorf("%s externallyRoutable = %v, want %v", tc.policy, got, tc.routable)
			}
			if got := policy.NeedsIsolationFirewall(tc.service); got != tc.isolation {
				t.Errorf("%s needsIsolationFirewall = %v, want %v", tc.policy, got, tc.isolation)
			}
		})
	}
	sealedPolicy := decoded[NetworkPolicy](t, `{"outboundDefault":"deny"}`)
	if sealedPolicy.NeedsIsolationFirewall(sealed) || sealedPolicy.DefaultEgress() != "deny" || sealedPolicy.EffectiveMode() != "host" {
		t.Errorf("sealed policy = %+v", sealedPolicy)
	}
	if (decoded[NetworkPolicy](t, `{"mode":"none"}`)).EffectiveMode() != "none" {
		t.Error("explicit mode was replaced by the host default")
	}
	for _, tc := range []struct {
		raw  string
		want bool
	}{{`null`, true}, {`true`, true}, {`false`, false}} {
		var flag *bool
		if err := json.Unmarshal([]byte(tc.raw), &flag); err != nil {
			t.Fatal(err)
		}
		if got := Enabled(flag); got != tc.want {
			t.Errorf("networkEnabled(%s) = %v, want %v", tc.raw, got, tc.want)
		}
	}
	if Enabled(nil) != true {
		t.Error("absent enablement flags must default to enabled")
	}
}

func TestNetworkEffectivePolicyResolution(t *testing.T) {
	effective := decoded[Network](t, `{
      "networkProfiles":{"lan":{"mode":"isolated","outboundDefault":"deny","lanAccess":true}},
      "services":{"app":{"networkProfile":"lan"},"web":{"network":{"mode":"host"}},"bare":{}}}`)
	app := effective.Services["app"]
	policy, err := effective.Policy(app)
	if err != nil || policy.EffectiveMode() != "isolated" || !policy.LanAccess || policy.DefaultEgress() != "deny" {
		t.Fatalf("profile policy = %+v (%v)", policy, err)
	}
	web := effective.Services["web"]
	if policy, err = effective.Policy(web); err != nil || policy.EffectiveMode() != "host" {
		t.Fatalf("inline policy = %+v (%v)", policy, err)
	}
	bare := effective.Services["bare"]
	if policy, err = effective.Policy(bare); err != nil || policy.EffectiveMode() != "host" || policy.DefaultEgress() != "allow" {
		t.Fatalf("absent policy = %+v (%v)", policy, err)
	}
	orphan := NetworkService{NetworkProfile: "lost"}
	if _, err := effective.Policy(orphan); err == nil || err.Error() != "compiled network profile is missing" {
		t.Fatalf("orphan profile error = %v", err)
	}
}

func TestNetworkEffectiveRequiresFirewall(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      bool
	}{
		{"exposed host listener", `{"services":{"web":{"network":{"mode":"host"},"listeners":{"site":{"firewall":true}}}}}`, true},
		{"private host listener", `{"services":{"web":{"network":{"mode":"host"},"listeners":{"site":{"firewall":false}}}}}`, false},
		{"host without listeners", `{"services":{"web":{"network":{"mode":"host"}}}}`, false},
		{"isolated sealed", `{"services":{"app":{"network":{"mode":"isolated","outboundDefault":"deny"}}}}`, false},
		{"isolated open", `{"services":{"app":{"network":{"mode":"isolated"}}}}`, true},
		{"isolated unmanaged", `{"services":{"app":{"managed":false,"network":{"mode":"isolated"}}}}`, false},
		{"isolated disabled", `{"services":{"app":{"enabled":false,"network":{"mode":"isolated"}}}}`, false},
		{"isolated session", `{"services":{"agent":{"network":{"mode":"isolated","outboundDefault":"deny"},"workload":{"kind":"session"}}}}`, false},
		{"disabled host listener", `{"services":{"web":{"enabled":false,"network":{"mode":"host"},"listeners":{"site":{}}}}}`, false},
		{"none mode", `{"services":{"app":{"network":{"mode":"none"}}}}`, false},
		{"empty", `{"services":{}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decoded[Network](t, tc.raw).RequiresFirewall()
			if err != nil || got != tc.want {
				t.Errorf("requiresFirewall(%s) = %v (%v), want %v", tc.raw, got, err, tc.want)
			}
		})
	}
	effective := decoded[Network](t, `{"services":{"app":{"networkProfile":"lost","network":{"mode":"isolated"}}}}`)
	if _, err := effective.RequiresFirewall(); err == nil {
		t.Error("requiresFirewall accepted a missing network profile")
	}
}

func TestUniquePortPairsUsesLexicalPortThenProtocol(t *testing.T) {
	input := [][2]string{{"80", "udp"}, {"443", "tcp"}, {"80", "tcp"}, {"80", "udp"}, {"443", "tcp"}}
	want := [][2]string{{"443", "tcp"}, {"80", "tcp"}, {"80", "udp"}}
	if got := UniquePortPairs(input); !slices.Equal(got, want) {
		t.Fatalf("port pairs = %v, want %v", got, want)
	}
	if UniquePortPairs(nil) != nil || UniquePortPairs([][2]string{}) == nil {
		t.Fatal("empty port pairs changed JSON representation")
	}
}

func TestVRF(t *testing.T) {
	vrf := "nv2vrf" + VLANKey("enp1s0", 42)[:7]
	for _, tc := range []struct {
		policy, want string
		value        string
	}{
		{`{}`, "", ""},
		{`{"vlanId":7}`, "network vlanId and vlanParent must be specified together", ""},
		{`{"vlanParent":"enp1s0"}`, "network vlanId and vlanParent must be specified together", ""},
		{`{"vlanId":0,"vlanParent":"enp1s0"}`, "network vlanId must be an integer from 1 through 4094", ""},
		{`{"vlanId":4095,"vlanParent":"enp1s0"}`, "network vlanId must be an integer from 1 through 4094", ""},
		{`{"vlanId":7,"vlanParent":"bad parent"}`, "network vlanParent is not a safe interface name", ""},
		{`{"vlanId":42,"vlanParent":"enp1s0"}`, "", vrf},
	} {
		got, err := VRF(decoded[NetworkPolicy](t, tc.policy))
		if tc.want != "" {
			if err == nil || err.Error() != tc.want {
				t.Errorf("VRF(%s) error = %v, want %q", tc.policy, err, tc.want)
			}
			continue
		}
		if err != nil || got != tc.value {
			t.Errorf("VRF(%s) = %q (%v), want %q", tc.policy, got, err, tc.value)
		}
	}
}
