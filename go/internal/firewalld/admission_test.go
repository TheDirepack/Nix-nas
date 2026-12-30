package firewalld

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
)

func admissionObjects(t *testing.T, policies ...policyObject) []nativeObject {
	t.Helper()
	objects := make([]nativeObject, 0, len(policies))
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

func managementPolicy(ingress string) policyObject {
	remote := projectedPolicy(remoteAdminPolicy, firewallrule.AdminTarget, firewallrule.AdminPriority, ingress, firewallrule.HostZone)
	remote.Ports = [][2]string{{"22", "tcp"}, {"80", "tcp"}, {"443", "tcp"}, {"443", "udp"}, {"5353", "udp"}}
	return remote
}

func TestFirewallAdmissionCoversEveryPathToTheHost(t *testing.T) {
	isolatedZone := objectName("z", "demo")
	isolatedHost := func() policyObject {
		return projectedPolicy(objectName("h", "demo"), "DROP", -50, isolatedZone, firewallrule.HostZone)
	}
	caddy := isolatedHost()
	caddy.Ports = [][2]string{{"443", "tcp"}, {"443", "udp"}, {"8080", "tcp"}}
	caddy.ForwardPorts = [][3]string{{"8443", "tcp", "443"}}
	caddy.RichRules = []map[string]string{{"action": "drop", "family": "ipv4", "destination": "10.0.0.0/8"}}
	if err := admitFirewall(admissionObjects(t, managementPolicy("nas-lan"), caddy), "nas-lan", nil); err != nil {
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
	lanHTTP := projectedPolicy(objectName("i", ":host-listeners"), "DROP", -50, "nas-lan", firewallrule.HostZone)
	lanHTTP.Ports = [][2]string{{"80", "tcp"}}
	vpn := map[string]firewallrule.Network{"vpn": {Zone: "nas-vpn", ID: 2}}
	vpnPolicy := func(ports [][2]string, forwards [][3]string) policyObject {
		policy := projectedPolicy(networkPolicyName("vpn"), firewallrule.AdminTarget, firewallrule.AdminPriority, "nas-vpn", firewallrule.HostZone)
		policy.Ports, policy.ForwardPorts = append(policy.Ports, ports...), append(policy.ForwardPorts, forwards...)
		return policy
	}
	sshPorts, door := [][2]string{{"22", "tcp"}}, [][3]string{{"443", "tcp", "1002"}}
	vpnListener := projectedPolicy(objectName("i", ":host-listeners:vpn"), "CONTINUE", -50, "nas-vpn", firewallrule.HostZone)
	vpnListener.Ports = [][2]string{{"8200", "tcp"}}
	if err := admitFirewall(admissionObjects(t, managementPolicy("nas-lan"), vpnPolicy(nil, door), vpnListener), "nas-lan", vpn); err != nil {
		t.Fatalf("a network without management was refused: %v", err)
	}
	managed := map[string]firewallrule.Network{"vpn": {Zone: "nas-vpn", ID: 2, SSH: true}}
	if err := admitFirewall(admissionObjects(t, managementPolicy("nas-lan"), vpnPolicy(sshPorts, door)), "nas-lan", managed); err != nil {
		t.Fatalf("SSH on a network that allows it was refused: %v", err)
	}
	vpnHTTPS := vpnListener
	vpnHTTPS.Ports = [][2]string{{"443", "tcp"}}
	privateDoor := projectedPolicy(objectName("h", "app"), "DROP", -50, isolatedZone, firewallrule.HostZone)
	privateDoor.Ports = [][2]string{{"1002", "tcp"}, {"1018", "udp"}}
	for name, tc := range map[string]struct {
		lan      string
		policies []policyObject
		want     string
		networks map[string]firewallrule.Network
	}{
		"SSH that the network forbids":  {"nas-lan", []policyObject{managementPolicy("nas-lan"), vpnPolicy(sshPorts, nil)}, "do not allow", vpn},
		"door of another network":       {"nas-lan", []policyObject{managementPolicy("nas-lan"), vpnPolicy(nil, [][3]string{{"443", "tcp", "1003"}})}, "the door", vpn},
		"network the appliance lacks":   {"nas-lan", []policyObject{managementPolicy("nas-lan"), vpnPolicy(nil, door)}, "management policy", nil},
		"listener of an absent network": {"nas-lan", []policyObject{managementPolicy("nas-lan"), vpnListener}, "zone of a network", nil},
		"listener on 443 of a network":  {"nas-lan", []policyObject{managementPolicy("nas-lan"), vpnHTTPS}, "management port", vpn},
		"network in the zone of the LAN": {"nas-lan", []policyObject{managementPolicy("nas-lan")}, "zone of its own",
			map[string]firewallrule.Network{"vpn": {Zone: "nas-lan", ID: 2}}},
		"management from public":                 {"nas-lan", []policyObject{managementPolicy("public")}, "configured LAN zone", nil},
		"management from a V2 zone":              {"nas-lan", []policyObject{managementPolicy(isolatedZone)}, "configured LAN zone", nil},
		"management with a rich rule":            {"nas-lan", []policyObject{richAdmin}, "rich rules", nil},
		"isolated workload opens ssh":            {"nas-lan", []policyObject{managementPolicy("nas-lan"), ssh}, "ssh or mDNS", nil},
		"isolated workload opens a private door": {"nas-lan", []policyObject{managementPolicy("nas-lan"), privateDoor}, "Caddy private doors", nil},
		"forward target is host ssh":             {"nas-lan", []policyObject{managementPolicy("nas-lan"), forwardToSSH}, "ssh or mDNS", nil},
		"portless rich rule to host":             {"nas-lan", []policyObject{managementPolicy("nas-lan"), everyPort}, "ssh or mDNS", nil},
		"rich rule to host mdns":                 {"nas-lan", []policyObject{managementPolicy("nas-lan"), mdnsRule}, "ssh or mDNS", nil},
		"LAN listener shadows http":              {"nas-lan", []policyObject{managementPolicy("nas-lan"), lanHTTP}, "management port", nil},
		"manifest for another LAN":               {"office", []policyObject{managementPolicy("nas-lan")}, "configured LAN zone", nil},
	} {
		err := admitFirewall(admissionObjects(t, tc.policies...), tc.lan, tc.networks)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheProjectedWayToAuthentikIsAdmitted(t *testing.T) {
	for name, raw := range map[string]string{
		"oidc":      `{"derived":{"signIns":{"demo":{"sso":"oidc","isolated":true,"host":"nas.test:8443"}}}}`,
		"ldap":      `{"derived":{"signIns":{"demo":{"sso":"ldap","isolated":true}}}}`,
		"oidc+ldap": `{"derived":{"signIns":{"a":{"sso":"oidc","isolated":true,"host":"nas.test:8443"},"b":{"sso":"ldap","isolated":true}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var effective appmodel.Network
			if err := json.Unmarshal([]byte(raw), &effective); err != nil {
				t.Fatal(err)
			}
			projection := New()
			if err := errors.Join(projection.AddAppliance("nas-lan"), projection.AddApplications(effective, "nas-lan")); err != nil {
				t.Fatal(err)
			}
			var objects []nativeObject
			projected := false
			for key, value := range projection.objects {
				projected = projected || strings.Contains(key, signInPolicy)
				data, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				object, err := parseFirewallObject(data)
				if err != nil {
					t.Fatalf("%s: %v", key, err)
				}
				objects = append(objects, object)
			}
			if err := admitFirewall(objects, "nas-lan", nil); err != nil || !projected {
				t.Fatalf("projected %v: %v", projected, err)
			}
		})
	}
}
