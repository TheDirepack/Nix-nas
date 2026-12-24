package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
)

func admissionObjects(t *testing.T, policies ...nativePolicy) []firewallObject {
	t.Helper()
	objects := make([]firewallObject, 0, len(policies))
	for _, policy := range policies {
		raw, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		object, err := parseFirewallObject(raw)
		if err != nil {
			t.Fatalf("%s: %v", policy.Name, err)
		}
		objects = append(objects, object)
	}
	return objects
}

func managementPolicy(ingress string) nativePolicy {
	remote := projectedPolicy(remoteAdminPolicy, firewallrule.AdminTarget, firewallrule.AdminPriority, ingress, firewallrule.HostZone)
	remote.Ports = [][2]string{{"22", "tcp"}, {"80", "tcp"}, {"443", "tcp"}, {"443", "udp"}, {"5353", "udp"}}
	return remote
}

func TestFirewallAdmissionCoversEveryPathToTheHost(t *testing.T) {
	isolatedZone := firewallName("z", "demo")
	isolatedHost := func() nativePolicy {
		return projectedPolicy(firewallName("h", "demo"), "DROP", -50, isolatedZone, firewallrule.HostZone)
	}
	caddy := isolatedHost()
	caddy.Ports = [][2]string{{"443", "tcp"}, {"443", "udp"}, {"8080", "tcp"}}
	caddy.ForwardPorts = [][3]string{{"8443", "tcp", "443"}}
	caddy.RichRules = []map[string]string{{"action": "drop", "family": "ipv4", "destination": "10.0.0.0/8"}}
	if err := admitFirewall(admissionObjects(t, managementPolicy("nas-lan"), caddy), "nas-lan"); err != nil {
		t.Fatalf("an isolated workload reaching Caddy was refused: %v", err)
	}

	richAdmin := managementPolicy("nas-lan")
	richAdmin.RichRules = []map[string]string{{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "8080", "protocol": "tcp"}}
	ssh := isolatedHost()
	ssh.Ports = [][2]string{{"22", "tcp"}}
	forwardToSSH := isolatedHost()
	forwardToSSH.ForwardPorts = [][3]string{{"8443", "tcp", "22"}}
	everyPort := isolatedHost()
	everyPort.RichRules = []map[string]string{{"action": "accept", "family": "ipv4", "destination": "10.0.0.1"}}
	mdnsRule := isolatedHost()
	mdnsRule.RichRules = []map[string]string{{"action": "accept", "family": "ipv4", "destination": "10.0.0.1", "port": "5353", "protocol": "udp"}}
	lanHTTP := projectedPolicy(firewallName("i", ":host-listeners"), "DROP", -50, "nas-lan", firewallrule.HostZone)
	lanHTTP.Ports = [][2]string{{"80", "tcp"}}
	for name, tc := range map[string]struct {
		lan      string
		policies []nativePolicy
		want     string
	}{
		"management from public":      {"nas-lan", []nativePolicy{managementPolicy("public")}, "configured LAN zone"},
		"management from a V2 zone":   {"nas-lan", []nativePolicy{managementPolicy(isolatedZone)}, "configured LAN zone"},
		"management with a rich rule": {"nas-lan", []nativePolicy{richAdmin}, "rich rules"},
		"isolated workload opens ssh": {"nas-lan", []nativePolicy{managementPolicy("nas-lan"), ssh}, "ssh or mDNS"},
		"forward target is host ssh":  {"nas-lan", []nativePolicy{managementPolicy("nas-lan"), forwardToSSH}, "ssh or mDNS"},
		"portless rich rule to host":  {"nas-lan", []nativePolicy{managementPolicy("nas-lan"), everyPort}, "ssh or mDNS"},
		"rich rule to host mdns":      {"nas-lan", []nativePolicy{managementPolicy("nas-lan"), mdnsRule}, "ssh or mDNS"},
		"LAN listener shadows http":   {"nas-lan", []nativePolicy{managementPolicy("nas-lan"), lanHTTP}, "management port"},
		"manifest for another LAN":    {"office", []nativePolicy{managementPolicy("nas-lan")}, "configured LAN zone"},
	} {
		err := admitFirewall(admissionObjects(t, tc.policies...), tc.lan)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
