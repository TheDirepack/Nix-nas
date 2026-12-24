package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
)

// A compiled desired-state document exercising both isolation directions: a
// bridged container attached to a shared network profile, a host-network native
// service publishing listeners, and an isolated coding session.
const networkPolicyDocument = `schemaVersion: 3
networkProfiles:
  lan:
    mode: isolated
    outboundDefault: deny
    lanAccess: true
    allowedHostPorts: [8443, 443]
    allowedEgress:
      - cidr: 10.0.0.0/8
        ports: [443, 80]
services:
  app:
    name: App
    workload: {kind: daemon}
    runtime: {type: oci, image: example.invalid/app:1, command: [app]}
    networkProfile: lan
    routes:
      web:
        target: {type: http, host: 127.0.0.1, port: 9443}
        exposure: {type: path, paths: [/app]}
        auth: {mode: public}
    listeners:
      api: {protocol: tcp, exposure: {port: 18443}}
  portal:
    name: Portal
    workload: {kind: daemon}
    runtime: {type: systemd, unit: portal.service}
    network: {mode: host}
    listeners:
      site: {protocol: tcp, exposure: {port: 8443}}
      admin: {protocol: tcp, exposure: {port: 8444}, targetPort: 8443}
      private: {protocol: tcp, exposure: {port: 9000}, firewall: false}
  agent:
    name: Coding session
    workload: {kind: session}
    runtime: {type: oci, image: example.invalid/agent:1, command: [agent]}
`

// The compiled effective state is a trust boundary: the projection commands
// re-validate every field they consume instead of trusting the compiler.
const networkEffectivePacket = `{
  "schemaVersion":3,
  "networkProfiles":{
    "lan":{"mode":"isolated","outboundDefault":"deny","lanAccess":true,"allowedHostPorts":[8443],
      "allowedEgress":[{"cidr":"10.0.0.0/8","ports":[443,80]}]}
  },
  "services":{
    "app":{"enabled":true,"managed":true,"networkProfile":"lan","runtime":{"type":"oci"},"workload":{"kind":"daemon"},
      "listeners":{"api":{"protocol":"tcp","exposure":{"port":18443},"firewall":true}},
      "routes":{"web":{"target":{"type":"http","host":"127.0.0.1","port":9443}}}},
    "web":{"enabled":true,"managed":true,"network":{"mode":"host"},"runtime":{"type":"oci"},
      "listeners":{"site":{"protocol":"tcp","exposure":{"port":8443},"firewall":true}}},
    "off":{"enabled":false,"network":{"mode":"host"},"runtime":{"type":"systemd"},
      "listeners":{"ghost":{"protocol":"tcp","exposure":{"port":9999},"firewall":true}}}
  },
  "derived":{"runtime":{"app":{"ownerUnit":"nas-v2-app.service"},"web":{"ownerUnit":"web.service"},
    "off":{"ownerUnit":"off.service"}}}
}`

const networkNoneExceptionPacket = `{
  "schemaVersion":3,
  "services":{
    "none":{"enabled":true,"managed":true,"runtime":{"type":"oci"},
      "network":{"mode":"none","allowedHostPorts":[80]}}
  }}`

const networkIsolatedSessionPacket = `{
  "schemaVersion":3,
  "services":{
    "agent":{"enabled":true,"managed":true,"runtime":{"type":"oci"},"workload":{"kind":"session"},
      "network":{"mode":"isolated","outboundDefault":"deny"}},
    "stack":{"enabled":true,"managed":true,"runtime":{"type":"compose"},
      "network":{"mode":"isolated"}},
    "vlan":{"enabled":true,"managed":true,"runtime":{"type":"quadlet"},
      "network":{"mode":"isolated","vlanParent":"enp1s0","vlanId":42}}
  },
  "derived":{"runtime":{"agent":{"ownerUnit":"nas-v2-agent.service"},"stack":{"ownerUnit":"nas-v2-stack.target"},
    "vlan":{"ownerUnit":"nas-v2-vlan.service"}}}
}`

func compileNetworkEffective(t *testing.T, document string) string {
	t.Helper()
	schema, err := loadOfflineSchema(v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := appspec.Parse([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	effective, err := schema.Compile(parsed, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func networkServiceJSON(t *testing.T, raw string) networkService {
	t.Helper()
	var service networkService
	if err := json.Unmarshal([]byte(raw), &service); err != nil {
		t.Fatal(raw, err)
	}
	return service
}

func networkPolicyJSON(t *testing.T, raw string) networkPolicy {
	t.Helper()
	var policy networkPolicy
	if err := json.Unmarshal([]byte(raw), &policy); err != nil {
		t.Fatal(raw, err)
	}
	return policy
}

func networkEffectiveJSON(t *testing.T, raw string) networkEffective {
	t.Helper()
	var effective networkEffective
	if err := json.Unmarshal([]byte(raw), &effective); err != nil {
		t.Fatal(raw, err)
	}
	return effective
}

func networkNameExpectation(kind, id string) string {
	return "nv2" + kind + fmt.Sprintf("%x", sha256.Sum256([]byte(id)))[:12]
}

// A single projected firewalld object; policies and zones decode into one shape.
type networkFirewallObject struct {
	Kind         string              `json:"kind"`
	Name         string              `json:"name"`
	Target       string              `json:"target"`
	Priority     int                 `json:"priority"`
	Ingress      string              `json:"ingress"`
	Egress       string              `json:"egress"`
	Ports        [][2]string         `json:"ports"`
	ForwardPorts [][3]string         `json:"forwardPorts"`
	RichRules    []map[string]string `json:"richRules"`
	Interface    string              `json:"interface"`
}

func decodeFirewallManifest(t *testing.T, raw string) (map[string]networkFirewallObject, []nativeOwner) {
	t.Helper()
	var manifest nativeFirewallManifest
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		t.Fatal(raw, err)
	}
	if manifest.SchemaVersion != 2 {
		t.Fatalf("manifest schemaVersion = %d, want 2", manifest.SchemaVersion)
	}
	objects := make(map[string]networkFirewallObject, len(manifest.Objects))
	for _, entry := range manifest.Objects {
		encoded, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		var object networkFirewallObject
		if err := json.Unmarshal(encoded, &object); err != nil {
			t.Fatal(string(encoded), err)
		}
		objects[object.Kind+"/"+object.Name] = object
	}
	return objects, manifest.Owners
}

func firewallProjectionManifest(t *testing.T, input string, args ...string) (map[string]networkFirewallObject, []nativeOwner) {
	t.Helper()
	raw := projectionOutput(t, 0, input, append([]string{"firewall-project"}, args...)...)
	return decodeFirewallManifest(t, raw)
}

func firewallProjectionRejects(t *testing.T, input, want string, args ...string) {
	t.Helper()
	diag := projectionOutput(t, 1, input, append([]string{"firewall-project"}, args...)...)
	if !strings.Contains(diag, want) {
		t.Fatalf("firewall-project diagnostics = %q, want %q", diag, want)
	}
}

func podmanNetworksRejects(t *testing.T, input, want string, args ...string) {
	t.Helper()
	diag := projectionOutput(t, 1, input, append([]string{"podman-networks"}, args...)...)
	if !strings.Contains(diag, want) {
		t.Fatalf("podman-networks diagnostics = %q, want %q", diag, want)
	}
}

func podmanNetworkEntries(t *testing.T, input string, args ...string) []podmanNetworkProjection {
	t.Helper()
	raw := projectionOutput(t, 0, input, append([]string{"podman-networks"}, args...)...)
	var entries []podmanNetworkProjection
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		t.Fatal(raw, err)
	}
	return entries
}

// Argument-count rejections carry no diagnostic, so only the status is checked.
func networkCommandStatus(t *testing.T, want int, input string, args ...string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if got := run(t.Context(), "nas-v2", args, strings.NewReader(input), &stdout, &stderr); got != want {
		t.Fatalf("%v returned %d, want %d, stdout %q, stderr %q", args, got, want, stdout.String(), stderr.String())
	}
}

func TestFirewallProjectionIsolatesBridgesAndExposesListeners(t *testing.T) {
	effective := compileNetworkEffective(t, networkPolicyDocument)
	objects, owners := firewallProjectionManifest(t, effective)

	zone := objects["zone/"+firewallName("z", "app")]
	if zone.Kind != "zone" || zone.Name != firewallName("z", "app") || zone.Interface != bridgeName("app") {
		t.Fatalf("isolated zone = %+v", zone)
	}
	hostPolicy := objects["policy/"+firewallName("h", "app")]
	if hostPolicy.Target != "DROP" || hostPolicy.Priority != -50 || hostPolicy.Ingress != zone.Name ||
		hostPolicy.Egress != "HOST" || !slices.Equal(hostPolicy.Ports, [][2]string{{"53", "tcp"}, {"53", "udp"}, {"443", "tcp"}, {"443", "udp"}, {"8443", "tcp"}, {"8443", "udp"}}) {
		t.Fatalf("isolated host policy = %+v", hostPolicy)
	}
	worldPolicy := objects["policy/"+firewallName("w", "app")]
	wantRules := []map[string]string{
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "80", "protocol": "tcp"},
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "80", "protocol": "udp"},
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "443", "protocol": "tcp"},
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8", "port": "443", "protocol": "udp"},
	}
	// lanAccess without the internet: the local ranges are accepted one by one.
	for _, block := range firewallrule.LocalBlocks() {
		wantRules = append(wantRules, map[string]string{"action": "accept", "family": "ipv4",
			"destination": fmt.Sprintf("%d.%d.%d.0/%d", block.A, block.B, block.C, block.Bits)})
	}
	if worldPolicy.Target != "DROP" || worldPolicy.Priority != 50 || worldPolicy.Ingress != zone.Name ||
		worldPolicy.Egress != "ANY" || !slices.EqualFunc(worldPolicy.RichRules, wantRules, maps.Equal) {
		t.Fatalf("isolated world policy = %+v", worldPolicy)
	}
	routePolicy := objects["policy/"+firewallName("r", "app")]
	if routePolicy.Target != "DROP" || routePolicy.Priority != -50 || routePolicy.Ingress != "HOST" ||
		routePolicy.Egress != zone.Name || !slices.Equal(routePolicy.Ports, [][2]string{{"9443", "tcp"}}) {
		t.Fatalf("isolated route policy = %+v", routePolicy)
	}
	listenerPolicy := objects["policy/"+firewallName("i", "app")]
	if listenerPolicy.Target != "DROP" || listenerPolicy.Priority != -50 || listenerPolicy.Ingress != "public" ||
		listenerPolicy.Egress != zone.Name || !slices.Equal(listenerPolicy.Ports, [][2]string{{"18443", "tcp"}}) {
		t.Fatalf("isolated listener policy = %+v", listenerPolicy)
	}
	sessionZone := objects["zone/"+firewallName("z", "agent")]
	sessionWorld := objects["policy/"+firewallName("w", "agent")]
	if sessionZone.Kind != "zone" || sessionWorld.Target != "DROP" || sessionWorld.Egress != "ANY" ||
		len(sessionWorld.RichRules) != 0 {
		t.Fatalf("session projection = %+v %+v", sessionZone, sessionWorld)
	}
	aggregate := objects["policy/"+firewallName("i", ":host-listeners")]
	if aggregate.Target != "CONTINUE" || aggregate.Priority != -50 || aggregate.Ingress != "public" ||
		aggregate.Egress != "HOST" || !slices.Equal(aggregate.Ports, [][2]string{{"8443", "tcp"}}) ||
		!slices.Equal(aggregate.ForwardPorts, [][3]string{{"8444", "tcp", "8443"}}) {
		t.Fatalf("host listener policy = %+v", aggregate)
	}
	remote := objects["policy/"+firewallName("m", "remote-admin")]
	if remote.Target != "CONTINUE" || remote.Priority != -300 || remote.Ingress != "public" || remote.Egress != "HOST" ||
		!slices.Equal(remote.Ports, [][2]string{{"22", "tcp"}, {"80", "tcp"}, {"443", "tcp"}, {"443", "udp"}, {"5353", "udp"}}) {
		t.Fatalf("remote-admin policy = %+v", remote)
	}
	for _, target := range []string{"off", "9999"} {
		if strings.Contains(fmt.Sprint(objects), target) {
			t.Fatalf("disabled service leaked into the projection: %v", objects)
		}
	}
	for _, owner := range []nativeOwner{
		{"_remote-admin", "policies/" + firewallName("m", "remote-admin")},
		{"agent", "zones/" + firewallName("z", "agent")},
		{"agent", "policies/" + firewallName("h", "agent")},
		{"agent", "policies/" + firewallName("w", "agent")},
		{"app", "zones/" + firewallName("z", "app")},
		{"app", "policies/" + firewallName("h", "app")},
		{"_default-network", "zones/" + defaultNetworkZone},
		{"app", "policies/" + firewallName("w", "app")},
		{"app", "policies/" + firewallName("r", "app")},
		{"app", "policies/" + firewallName("i", "app")},
		{"portal", "policies/" + firewallName("i", ":host-listeners")},
	} {
		if !slices.Contains(owners, owner) {
			t.Fatalf("owners missing %+v: %+v", owner, owners)
		}
	}
	if !slices.IsSortedFunc(owners, func(a, b nativeOwner) int {
		return strings.Compare(a.Service+a.Target, b.Service+b.Target)
	}) {
		t.Fatalf("owners are not sorted: %+v", owners)
	}
	if len(owners) != 13 {
		t.Fatalf("owners = %+v", owners)
	}
	// Empty collections must render as arrays for the native reconciler.
	raw := projectionOutput(t, 0, effective, "firewall-project")
	for _, empty := range []string{`"ports":[]`, `"forwardPorts":[]`, `"richRules":[]`} {
		if !strings.Contains(raw, empty) {
			t.Fatalf("projection missing %s: %s", empty, raw)
		}
	}
}

func TestFirewallProjectionScopesAndZoneValidation(t *testing.T) {
	effective := compileNetworkEffective(t, networkPolicyDocument)
	remote := firewallName("m", "remote-admin")
	appZone := "zone/" + firewallName("z", "app")

	objects, owners := firewallProjectionManifest(t, effective, "--scope", "remote")
	if len(objects) != 4 || objects["policy/"+remote].Kind != "policy" || objects["zone/"+defaultNetworkZone].Interface != "podman0" ||
		!slices.Contains(owners, nativeOwner{"_remote-admin", "policies/" + remote}) {
		t.Fatalf("remote scope = %+v %+v", objects, owners)
	}
	objects, owners = firewallProjectionManifest(t, effective, "--scope", "applications")
	if _, ok := objects["policy/"+remote]; ok || objects[appZone].Kind != "zone" || len(owners) != 9 {
		t.Fatalf("applications scope = %+v %+v", objects, owners)
	}
	if raw := projectionOutput(t, 0, effective, "firewall-project", "--scope", "required"); raw != "true\n" {
		t.Fatalf("required scope = %q", raw)
	}
	if raw := projectionOutput(t, 0, `{"services":{"quiet":{"network":{"mode":"none"}}}}`, "firewall-project", "--scope", "required"); raw != "false\n" {
		t.Fatalf("quiet required scope = %q", raw)
	}
	if raw := projectionOutput(t, 0, `{"services":{}}`, "firewall-project", "--scope", "required"); raw != "false\n" {
		t.Fatalf("empty required scope = %q", raw)
	}
	objects, _ = firewallProjectionManifest(t, effective, "--lan-zone", "trusted")
	if objects["policy/"+remote].Ingress != "trusted" || objects["policy/"+firewallName("i", "app")].Ingress != "trusted" ||
		objects["policy/"+firewallName("i", ":host-listeners")].Ingress != "trusted" {
		t.Fatalf("custom LAN zone = %+v", objects)
	}
	// The zone grammar allows one leading character plus sixteen more.
	objects, _ = firewallProjectionManifest(t, effective, "--lan-zone", strings.Repeat("z", 17))
	if objects["policy/"+remote].Ingress != strings.Repeat("z", 17) {
		t.Fatalf("seventeen character LAN zone = %+v", objects)
	}
	for _, zone := range []string{"-leading", "has space", strings.Repeat("z", 18)} {
		projectionOutput(t, 2, effective, "firewall-project", "--lan-zone", zone)
	}
	projectionOutput(t, 2, effective, "firewall-project", "--lan-zone", strings.Repeat("z", 18))
	networkCommandStatus(t, 2, effective, "firewall-project", "unexpected")
	projectionOutput(t, 2, effective, "firewall-project", "--bogus")
	firewallProjectionRejects(t, effective, "invalid firewall projection scope", "--scope", "worldwide")
	for _, input := range []string{"{}", `{"services":null}`, "{", `{"networkProfiles":{},"services":{"x":1}}`} {
		firewallProjectionRejects(t, input, "compiled effective state is missing or has invalid services", "--scope", "required")
	}
	oversize := `{"services":{},"pad":"` + strings.Repeat("a", 64<<20) + `"}`
	firewallProjectionRejects(t, oversize, "compiled effective state is missing or has invalid services", "--scope", "required")
}

func TestFirewallProjectionRejectsUnsafeEffectiveState(t *testing.T) {
	for _, tc := range []struct {
		name, from, to, want string
	}{
		{"missing profile", `"networkProfile":"lan"`, `"networkProfile":"lost"`, "compiled network profile is missing"},
		{"unix route", `"target":{"type":"http","host":"127.0.0.1","port":9443}`,
			`"target":{"type":"unix-http","socket":"/run/app.sock"}`, "cannot use a host Unix-socket target"},
		{"host port range", `"allowedHostPorts":[8443]`, `"allowedHostPorts":[70000]`, "allowedHostPorts values are invalid"},
		{"egress cidr", `"cidr":"10.0.0.0/8"`, `"cidr":"10.0.0.0/8.0.0.1"`, `invalid allowedEgress CIDR "10.0.0.0/8.0.0.1"`},
		{"egress port", `"ports":[443,80]`, `"ports":[0]`, "allowedEgress ports are invalid"},
		{"unsupported mode", `"lan":{"mode":"isolated"`, `"lan":{"mode":"nat"`, `unsupported network mode "nat"`},
		{"exposed none", `"network":{"mode":"host"}`, `"network":{"mode":"none"}`, `network=none service "web" cannot expose listeners`},
		{"unmanaged isolated", `"app":{"enabled":true,"managed":true`, `"app":{"enabled":true,"managed":false`,
			`unmanaged isolated service "app" has no V2-owned bridge`},
		{"isolated runtime", `"runtime":{"type":"oci"},"workload":{"kind":"daemon"}`, `"runtime":{"type":"vm"},"workload":{"kind":"daemon"}`,
			`isolated service "app" requires a runtime with a stable V2 bridge`},
		{"route port", `"port":9443}`, `"port":70000}`, `compiled route "web" is missing a TCP port`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			firewallProjectionRejects(t, strings.Replace(networkEffectivePacket, tc.from, tc.to, 1), tc.want)
		})
	}
	t.Run("profile resolution", func(t *testing.T) {
		firewallProjectionRejects(t, strings.Replace(networkEffectivePacket, `"networkProfile":"lan"`, `"networkProfile":"lost"`, 1),
			"compiled network profile is missing", "--scope", "required")
	})
	t.Run("duplicate target", func(t *testing.T) {
		const packet = `{"schemaVersion":3,"services":{
      ":host-listeners":{"enabled":true,"managed":true,"network":{"mode":"isolated"},"runtime":{"type":"oci"},
        "listeners":{"api":{"protocol":"tcp","exposure":{"port":18080}}}},
      "web":{"enabled":true,"managed":true,"network":{"mode":"host"},"runtime":{"type":"systemd"},
        "listeners":{"site":{"protocol":"tcp","exposure":{"port":8443}}}}}}`
		firewallProjectionRejects(t, packet, "duplicate generated firewalld target")
	})
}

func TestPodmanNetworksProjectsIsolatedBridges(t *testing.T) {
	effective := compileNetworkEffective(t, networkPolicyDocument)
	entries := podmanNetworkEntries(t, effective)
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	session, app := entries[0], entries[1]
	if session.Reference != "nas-v2-snet-agent.network" || session.Owner != "nas-v2-session-agent.target" ||
		!strings.Contains(session.Source, "NetworkName=nas-v2-session-agent\n") ||
		!strings.Contains(session.Source, "PartOf=nas-v2-session-agent.target\n") ||
		!strings.Contains(session.Source, "Internal=true\n") {
		t.Fatalf("session network = %+v", session)
	}
	if app.Reference != "nas-v2-net-app.network" || app.Owner != "nas-v2-app.service" ||
		!strings.Contains(app.Source, "Description=Managed Services V2 isolated network for app\n") ||
		!strings.Contains(app.Source, "NetworkName=nas-v2-app\n") ||
		!strings.Contains(app.Source, "InterfaceName="+bridgeName("app")+"\n") ||
		!strings.Contains(app.Source, "Driver=bridge\n") || !strings.Contains(app.Source, "Internal=false\n") ||
		!strings.Contains(app.Source, "Options=isolate=strict\n") ||
		!strings.Contains(app.Source, "NetworkDeleteOnStop=true\n") {
		t.Fatalf("app network = %+v", app)
	}
	if raw := projectionOutput(t, 0, `{"services":{"web":{"network":{"mode":"host"}}}}`, "podman-networks"); raw != "[]\n" {
		t.Fatalf("host-only projection = %q", raw)
	}
	if raw := projectionOutput(t, 0, `{"services":{"none":{"network":{"mode":"none"}}}}`, "podman-networks"); raw != "[]\n" {
		t.Fatalf("none-only projection = %q", raw)
	}
	flat := podmanNetworkEntries(t, `{"services":{"quiet":{"network":{"mode":"host"}},"still":{"network":{"mode":"none"}}}}`)
	if len(flat) != 0 {
		t.Fatalf("unbridged projection = %+v", flat)
	}
}

func TestPodmanNetworksIsolatedRuntimeVariants(t *testing.T) {
	entries := podmanNetworkEntries(t, networkIsolatedSessionPacket)
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	stack := entries[1]
	if stack.Reference != "nas-v2-net-stack.network" || stack.Owner != "nas-v2-stack.target" ||
		!strings.Contains(stack.Source, "NetworkName=nas-v2-stack\n") {
		t.Fatalf("compose network = %+v", stack)
	}
	vlan := entries[2]
	vrf := "nv2vrf" + vlanKey("enp1s0", 42)[:7]
	if vlan.Reference != "nas-v2-net-vlan.network" || !strings.Contains(vlan.Source, "Options=vrf="+vrf+"\n") {
		t.Fatalf("VLAN network = %+v", vlan)
	}
	var topology vlanEffective
	if err := json.Unmarshal([]byte(networkIsolatedSessionPacket), &topology); err != nil {
		t.Fatal(err)
	}
	desired, err := compileVLANs(topology, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(desired.Interfaces, func(link nmstateInterface) bool { return link.Type == "vrf" && link.Name == vrf }) {
		t.Fatalf("VRF %q missing from nmstate topology %+v", vrf, desired.Interfaces)
	}
	podmanNetworksRejects(t, networkIsolatedSessionPacket, "requires the V2 firewalld policy projection", "--firewalld=false")
}

func TestPodmanNetworksRejectsUnsafeEffectiveState(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		args              []string
	}{
		{"missing profile", strings.Replace(networkEffectivePacket, `"networkProfile":"lan"`, `"networkProfile":"lost"`, 1),
			"compiled network profile is missing", nil},
		{"host restrictions", strings.Replace(networkEffectivePacket, `"network":{"mode":"host"}`, `"network":{"mode":"host","outboundDefault":"deny"}`, 1),
			"restrictions are not safely attributable to one workload", nil},
		{"none exposed", strings.Replace(networkEffectivePacket, `"network":{"mode":"host"}`, `"network":{"mode":"none"}`, 1),
			`service "web" network=none cannot expose listeners/routes`, nil},
		{"none exceptions", networkNoneExceptionPacket, "network=none cannot contain network exceptions", nil},
		{"session runtime", strings.Replace(networkEffectivePacket, `"runtime":{"type":"oci"},"workload":{"kind":"daemon"}`,
			`"runtime":{"type":"quadlet"},"workload":{"kind":"session"}`, 1), "requires direct OCI runtime", nil},
		{"session endpoints", strings.Replace(networkEffectivePacket, `"runtime":{"type":"oci"},"workload":{"kind":"daemon"}`,
			`"runtime":{"type":"oci"},"workload":{"kind":"session"}`, 1), "cannot expose fixed routes/listeners", nil},
		{"vlan half", strings.Replace(networkEffectivePacket, `"network":{"mode":"host"}`,
			`"network":{"mode":"host","vlanId":7}`, 1), "network vlanId and vlanParent must be specified together", nil},
		{"vlan range", strings.Replace(networkEffectivePacket, `"network":{"mode":"host"}`,
			`"network":{"mode":"host","vlanId":9000,"vlanParent":"enp1s0"}`, 1),
			"network vlanId must be an integer from 1 through 4094", nil},
		{"vlan parent", strings.Replace(networkEffectivePacket, `"network":{"mode":"host"}`,
			`"network":{"mode":"host","vlanId":7,"vlanParent":"bad parent"}`, 1), "network vlanParent is not a safe interface name", nil},
		{"unsupported mode", strings.Replace(networkEffectivePacket, `"network":{"mode":"host"}`, `"network":{"mode":"bridge"}`, 1),
			`unsupported network mode "bridge"`, nil},
		{"service id", strings.ReplaceAll(networkEffectivePacket, `"app"`, `"_app"`), `invalid V2 service ID "_app"`, nil},
		{"owner unit", strings.Replace(networkEffectivePacket, `"app":{"ownerUnit":"nas-v2-app.service"}`,
			`"app":{"ownerUnit":"nas-v2 app.service"}`, 1), `isolated container service "app" has an invalid owner unit`, nil},
		{"firewall transaction", networkEffectivePacket, "requires the V2 firewalld policy projection", []string{"--firewalld=false"}},
		{"missing services", `{"schemaVersion":3}`, "compiled effective state is missing or has invalid services", nil},
		{"invalid services", `{"services":"none"}`, "compiled effective state is missing or has invalid services", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			podmanNetworksRejects(t, tc.input, tc.want, tc.args...)
		})
	}
	networkCommandStatus(t, 2, networkEffectivePacket, "podman-networks", "unexpected")
	projectionOutput(t, 2, networkEffectivePacket, "podman-networks", "--bogus")
	podmanNetworkEntries(t, networkEffectivePacket, "--firewalld")
}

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
			service := networkServiceJSON(t, tc.service)
			got, err := podmanNetworkRef("app", service, networkPolicyJSON(t, tc.policy), "", tc.firewalld)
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

func TestNetworkPolicyExposureAndIsolation(t *testing.T) {
	sealed := networkService{}
	exposed := networkServiceJSON(t, `{"listeners":{"api":{}}}`)
	routed := networkServiceJSON(t, `{"routes":{"web":{}}}`)
	for _, tc := range []struct {
		name, policy string
		service      networkService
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
			policy := networkPolicyJSON(t, tc.policy)
			if got := policy.externallyRoutable(); got != tc.routable {
				t.Errorf("%s externallyRoutable = %v, want %v", tc.policy, got, tc.routable)
			}
			if got := policy.needsIsolationFirewall(tc.service); got != tc.isolation {
				t.Errorf("%s needsIsolationFirewall = %v, want %v", tc.policy, got, tc.isolation)
			}
		})
	}
	sealedPolicy := networkPolicyJSON(t, `{"outboundDefault":"deny"}`)
	if sealedPolicy.needsIsolationFirewall(sealed) || sealedPolicy.defaultEgress() != "deny" || sealedPolicy.mode() != "host" {
		t.Errorf("sealed policy = %+v", sealedPolicy)
	}
	if (networkPolicyJSON(t, `{"mode":"none"}`)).mode() != "none" {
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
		if got := networkEnabled(flag); got != tc.want {
			t.Errorf("networkEnabled(%s) = %v, want %v", tc.raw, got, tc.want)
		}
	}
	if networkEnabled(nil) != true {
		t.Error("absent enablement flags must default to enabled")
	}
}

func TestNetworkEffectivePolicyResolution(t *testing.T) {
	effective := networkEffectiveJSON(t, `{
      "networkProfiles":{"lan":{"mode":"isolated","outboundDefault":"deny","lanAccess":true}},
      "services":{"app":{"networkProfile":"lan"},"web":{"network":{"mode":"host"}},"bare":{}}}`)
	app := effective.Services["app"]
	policy, err := effective.policy(app)
	if err != nil || policy.mode() != "isolated" || !policy.LanAccess || policy.defaultEgress() != "deny" {
		t.Fatalf("profile policy = %+v (%v)", policy, err)
	}
	web := effective.Services["web"]
	if policy, err = effective.policy(web); err != nil || policy.mode() != "host" {
		t.Fatalf("inline policy = %+v (%v)", policy, err)
	}
	bare := effective.Services["bare"]
	if policy, err = effective.policy(bare); err != nil || policy.mode() != "host" || policy.defaultEgress() != "allow" {
		t.Fatalf("absent policy = %+v (%v)", policy, err)
	}
	orphan := networkService{NetworkProfile: "lost"}
	if _, err := effective.policy(orphan); err == nil || err.Error() != "compiled network profile is missing" {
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
			got, err := networkEffectiveJSON(t, tc.raw).requiresFirewall()
			if err != nil || got != tc.want {
				t.Errorf("requiresFirewall(%s) = %v (%v), want %v", tc.raw, got, err, tc.want)
			}
		})
	}
	effective := networkEffectiveJSON(t, `{"services":{"app":{"networkProfile":"lost","network":{"mode":"isolated"}}}}`)
	if _, err := effective.requiresFirewall(); err == nil {
		t.Error("requiresFirewall accepted a missing network profile")
	}
}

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
	rules, err := egressRules(networkPolicy{})
	if err != nil || rules == nil || len(rules) != 0 {
		t.Fatalf("absent egress rules = %v (%v)", rules, err)
	}
	rules, err = egressRules(networkPolicyJSON(t, `{"allowedEgress":[{"cidr":"10.0.0.0/8"},{"cidr":"2001:db8::/32"}]}`))
	if err != nil || !slices.EqualFunc(rules, []map[string]string{
		{"action": "accept", "family": "ipv4", "destination": "10.0.0.0/8"},
		{"action": "accept", "family": "ipv6", "destination": "2001:db8::/32"},
	}, maps.Equal) {
		t.Fatalf("destination rules = %v (%v)", rules, err)
	}
	rules, err = egressRules(networkPolicyJSON(t, `{"allowedEgress":[{"cidr":"10.0.0.0/8","ports":[443,80,443]}]}`))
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
		if _, err := egressRules(networkPolicyJSON(t, tc.policy)); err == nil || err.Error() != tc.want {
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
		listener := networkServiceJSON(t, `{"listeners":{"web":`+tc.raw+`}}`).Listeners["web"]
		port, err := listener.port()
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
	service := networkServiceJSON(t, `{"listeners":{
      "site":{"protocol":"tcp","exposure":{"port":8443}},
      "remap":{"protocol":"tcp","exposure":{"port":8444},"targetPort":8443},
      "identity":{"protocol":"tcp","exposure":{"port":8443},"targetPort":8443},
      "range":{"protocol":"udp","exposure":{"start":30000,"end":30002}},
      "private":{"protocol":"tcp","exposure":{"port":9000},"firewall":false},
      "duplicate":{"protocol":"tcp","exposure":{"port":8443}}}}`)
	ports, forwards, err := firewallListeners(service, true)
	wantPorts := [][2]string{{"30000-30002", "udp"}, {"8443", "tcp"}}
	if err != nil || !slices.Equal(ports, wantPorts) || !slices.Equal(forwards, [][3]string{{"8444", "tcp", "8443"}}) {
		t.Fatalf("host listeners = %v %v (%v)", ports, forwards, err)
	}
	isolated := networkServiceJSON(t, `{"listeners":{
      "site":{"protocol":"tcp","exposure":{"port":8022},"targetPort":22},
      "range":{"protocol":"udp","exposure":{"start":30000,"end":30002}},
      "private":{"protocol":"tcp","exposure":{"port":9000},"firewall":false},
      "duplicate":{"protocol":"tcp","exposure":{"port":8443}}}}`)
	ports, _, err = firewallListeners(isolated, false)
	if err != nil || !slices.Equal(ports, [][2]string{{"22", "tcp"}, {"30000-30002", "udp"}, {"8443", "tcp"}}) {
		t.Fatalf("isolated listeners = %v (%v)", ports, err)
	}
	for _, raw := range []string{`{"protocol":"sctp","exposure":{"port":8443}}`, `{"protocol":"tcp"}`} {
		broken := networkServiceJSON(t, `{"listeners":{"site":`+raw+`}}`)
		for _, host := range []bool{true, false} {
			if _, _, err := firewallListeners(broken, host); err == nil ||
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
			remap := networkServiceJSON(t, `{"listeners":{"remap":`+tc.raw+`}}`)
			if _, _, err := firewallListeners(remap, host); err == nil || err.Error() != tc.want {
				t.Errorf("%s firewallListeners(%v) error = %v, want %q", tc.raw, host, err, tc.want)
			}
		}
	}
	remap := networkServiceJSON(t, `{"listeners":{"remap":{"protocol":"tcp","exposure":{"port":8022},"targetPort":22}}}`)
	if _, _, err := firewallListeners(remap, true); err == nil ||
		err.Error() != "listener targetPort 22/tcp belongs to the appliance management plane" {
		t.Errorf("a host listener redirected to a management port: %v", err)
	}
}

func TestNetworkRouteFirewallPorts(t *testing.T) {
	service := networkServiceJSON(t, `{"listeners":{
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
		broken := networkServiceJSON(t, tc.raw)
		if _, err := firewallRoutes(broken); err == nil || err.Error() != tc.want {
			t.Errorf("%s routes error = %v, want %q", tc.raw, err, tc.want)
		}
	}
}

func TestFirewallProjectionStructureAndIsolation(t *testing.T) {
	projection := nativeFirewallProjection{objects: map[string]any{}, owners: []nativeOwner{}}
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
	if _, ok := projection.objects["policies/nv2h"]; !ok || !slices.Contains(projection.owners, nativeOwner{"app", "policies/nv2h"}) {
		t.Fatalf("addPolicy result = %+v %+v", projection.objects, projection.owners)
	}
	projection.objects["zones/z"] = map[string]string{"kind": "zone", "name": "z"}
	projection.owners = append(projection.owners, nativeOwner{"web", "zones/z"})
	manifest := projection.output()
	emitted, ok := manifest.Objects[1].(nativePolicy)
	emittedZone, zoneOK := manifest.Objects[2].(map[string]string)
	if manifest.Objects[0] != 1 || !ok || emitted.Name != policy.Name || emitted.Target != policy.Target ||
		emitted.Priority != policy.Priority || emitted.Ingress != policy.Ingress || emitted.Egress != policy.Egress ||
		!zoneOK || emittedZone["kind"] != "zone" ||
		!slices.Equal(manifest.Owners, []nativeOwner{{"app", "policies/a"}, {"app", "policies/nv2h"}, {"web", "zones/z"}}) {
		t.Fatalf("projection output = %+v", manifest)
	}

	service := networkServiceJSON(t, `{"enabled":true,"managed":true,"runtime":{"type":"oci"},"workload":{"kind":"daemon"}}`)
	sealed := networkPolicyJSON(t, `{"mode":"isolated","outboundDefault":"deny"}`)
	sealedProjection := nativeFirewallProjection{objects: map[string]any{}, owners: []nativeOwner{}}
	if err := sealedProjection.serveIsolated("app", "public", service, sealed); err != nil {
		t.Fatal(err)
	}
	if len(sealedProjection.objects) != 3 {
		t.Fatalf("sealed isolated objects = %v", slices.Sorted(maps.Keys(sealedProjection.objects)))
	}
	for _, name := range []string{firewallName("h", "app"), firewallName("w", "app")} {
		if _, ok := sealedProjection.objects["policies/"+name]; !ok {
			t.Fatalf("sealed isolated projection missing %s", name)
		}
	}
	want := nativeFirewallProjection{objects: map[string]any{}, owners: []nativeOwner{}}
	if err := want.serveIsolated("app", "public", networkServiceJSON(t, `{"managed":false,"runtime":{"type":"oci"}}`), sealed); err == nil ||
		err.Error() != `unmanaged isolated service "app" has no V2-owned bridge to receive firewalld policy` {
		t.Fatalf("unmanaged error = %v", err)
	}
	if err := want.serveIsolated("app", "public", networkServiceJSON(t, `{"runtime":{"type":"vm"}}`), sealed); err == nil ||
		err.Error() != `isolated service "app" requires a runtime with a stable V2 bridge` {
		t.Fatalf("runtime error = %v", err)
	}
	open := networkPolicyJSON(t, `{"mode":"isolated"}`)
	openProjection := nativeFirewallProjection{objects: map[string]any{}, owners: []nativeOwner{}}
	if err := openProjection.serveIsolated("app", "public", service, open); err != nil {
		t.Fatal(err)
	}
	outbound := openProjection.objects["policies/"+firewallName("w", "app")].(nativePolicy)
	if outbound.Target != "ACCEPT" || outbound.Egress != "ANY" || len(outbound.RichRules) != len(firewallrule.LocalBlocks())+1 ||
		slices.ContainsFunc(outbound.RichRules, func(rule map[string]string) bool { return rule["action"] != "drop" }) {
		t.Fatalf("default outbound policy = %+v", outbound)
	}
	ports := networkPolicyJSON(t, `{"mode":"isolated","allowedHostPorts":[70000]}`)
	if err := want.serveIsolated("app", "public", service, ports); err == nil ||
		err.Error() != "allowedHostPorts values are invalid" {
		t.Fatalf("host port error = %v", err)
	}
	// Generated names are unique per service, so these clashes only guard the
	// boundary where a stale object is already registered under the same name.
	zoneClash := nativeFirewallProjection{
		objects: map[string]any{"zones/" + firewallName("z", "app"): map[string]string{}}, owners: []nativeOwner{},
	}
	if err := zoneClash.serveIsolated("app", "public", service, sealed); err == nil ||
		!strings.Contains(err.Error(), "duplicate generated firewalld target") {
		t.Fatalf("zone clash error = %v", err)
	}
	policyClash := nativeFirewallProjection{
		objects: map[string]any{"policies/" + firewallName("h", "app"): nativePolicy{}}, owners: []nativeOwner{},
	}
	if err := policyClash.serveIsolated("app", "public", service, sealed); err == nil ||
		!strings.Contains(err.Error(), "duplicate generated firewalld target") {
		t.Fatalf("policy clash error = %v", err)
	}
}

func TestFirewallApplicationProjectionModes(t *testing.T) {
	aggregate := func(effective string) *nativeFirewallProjection {
		projection := nativeFirewallProjection{objects: map[string]any{}, owners: []nativeOwner{}}
		if err := projection.serveApplications(networkEffectiveJSON(t, effective), "public"); err != nil {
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
	name := firewallName("i", ":host-listeners")
	host, ok := projection.objects["policies/"+name].(nativePolicy)
	if !ok || host.Ingress != "public" || host.Egress != "HOST" || host.Priority != -50 ||
		!slices.Equal(host.Ports, [][2]string{{"30000-30001", "udp"}, {"8443", "tcp"}}) ||
		!slices.Equal(host.ForwardPorts, [][3]string{{"137", "udp", "10137"}, {"8444", "tcp", "8443"}}) {
		t.Fatalf("aggregate host policy = %+v", host)
	}
	if !slices.Equal(projection.owners, []nativeOwner{{"one", "policies/" + name}, {"three", "policies/" + name},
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
		{`{"services":{"app":{"network":{"mode":"none"},"listeners":{"site":{"protocol":"sctp","exposure":{"port":8443}}}}}}`,
			"compiled listener exposure or protocol is invalid"},
		{`{"services":{"web":{"network":{"mode":"host"},"listeners":{"site":{"protocol":"udp"}}}}}`,
			"compiled listener exposure or protocol is invalid"},
		{`{"services":{"app":{"network":{"mode":"macvlan"}}}}`, `unsupported network mode "macvlan"`},
		{`{"services":{"app":{"networkProfile":"lost","network":{"mode":"isolated"}}}}`, "compiled network profile is missing"},
	} {
		broken := nativeFirewallProjection{objects: map[string]any{}, owners: []nativeOwner{}}
		err := broken.serveApplications(networkEffectiveJSON(t, tc.effective), "public")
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
		name := firewallName(kind, id)
		if !pattern.MatchString(name) {
			t.Errorf("firewallName(%q, %q) = %q", kind, id, name)
		}
		if want := networkNameExpectation(kind, id); name != want {
			t.Errorf("firewallName(%q, %q) = %q, want %q", kind, id, name, want)
		}
	}
	if firewallName("h", "app") == firewallName("h", "web") {
		t.Error("distinct services share a host policy name")
	}
	bridge := regexp.MustCompile(`^nv2[0-9a-f]{11}$`)
	if !bridge.MatchString(bridgeName("app")) || bridgeName("app") != "nv2"+fmt.Sprintf("%x", sha256.Sum256([]byte("app")))[:11] {
		t.Errorf("bridgeName(app) = %q", bridgeName("app"))
	}
}

func TestPodmanNetworkUnitsAndVRF(t *testing.T) {
	network := func(vrf, service, policy string) string {
		var state struct {
			Service networkService
			Policy  networkPolicy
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
		!strings.Contains(unit, "InterfaceName="+bridgeName("app")+"\n") ||
		!strings.HasSuffix(unit, "Internal=true\nOptions=isolate=strict\nNetworkDeleteOnStop=true\n") ||
		strings.Contains(unit, "vrf=") {
		t.Fatalf("unit without VRF = %q", unit)
	}
	vrf := "nv2vrf" + vlanKey("enp1s0", 42)[:7]
	routed := network(vrf, "{"+route+"}", "{}")
	if !strings.Contains(routed, "Internal=false\nOptions=isolate=strict\nOptions=vrf="+vrf+"\nNetworkDeleteOnStop=true\n") {
		t.Fatalf("unit with VRF = %q", routed)
	}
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
		got, err := networkVRF(networkPolicyJSON(t, tc.policy))
		if tc.want != "" {
			if err == nil || err.Error() != tc.want {
				t.Errorf("networkVRF(%s) error = %v, want %q", tc.policy, err, tc.want)
			}
			continue
		}
		if err != nil || got != tc.value {
			t.Errorf("networkVRF(%s) = %q (%v), want %q", tc.policy, got, err, tc.value)
		}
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

func TestUniquePortPairsUsesLexicalPortThenProtocol(t *testing.T) {
	input := [][2]string{{"80", "udp"}, {"443", "tcp"}, {"80", "tcp"}, {"80", "udp"}, {"443", "tcp"}}
	want := [][2]string{{"443", "tcp"}, {"80", "tcp"}, {"80", "udp"}}
	if got := uniquePortPairs(input); !slices.Equal(got, want) {
		t.Fatalf("port pairs = %v, want %v", got, want)
	}
	if uniquePortPairs(nil) != nil || uniquePortPairs([][2]string{}) == nil {
		t.Fatal("empty port pairs changed JSON representation")
	}
}

func TestApplyFirewalldProjectionKeepsRemoteAdminAheadOfHostListeners(t *testing.T) {
	network, err := readNetworkEffective(strings.NewReader(networkEffectivePacket))
	if err != nil {
		t.Fatal(err)
	}
	files, err := applyFirewalldProjection(network, t.TempDir(), "nas-lan")
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	var manifest struct {
		Objects []nativePolicy
		Owners  []nativeOwner
	}
	if err := json.Unmarshal(files[0].Data, &manifest); err != nil {
		t.Fatal(err)
	}
	remote := "policies/" + firewallName("m", "remote-admin")
	if !slices.Contains(manifest.Owners, nativeOwner{"_remote-admin", remote}) {
		t.Fatalf("apply manifest lacks the remote-admin owner: %+v", manifest.Owners)
	}
	for _, object := range manifest.Objects {
		if "policies/"+object.Name == remote {
			if object.Target != "CONTINUE" || object.Priority != -300 || object.Ingress != "nas-lan" || object.Egress != "HOST" ||
				!slices.Equal(object.Ports, [][2]string{{"22", "tcp"}, {"80", "tcp"}, {"443", "tcp"}, {"443", "udp"}, {"5353", "udp"}}) {
				t.Fatalf("remote-admin policy drifted: %+v", object)
			}
			return
		}
	}
	t.Fatalf("apply manifest lacks the remote-admin policy: %s", files[0].Data)
}
