package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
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
	schema, err := compiler.LoadSchema(v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json"))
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

type networkFirewallOwner struct{ Service, Target string }

// networkDefaultZone is the zone of the shared Podman network.
var networkDefaultZone = networkNameExpectation("z", ":default-network")

func decodeFirewallManifest(t *testing.T, raw string) (map[string]networkFirewallObject, []networkFirewallOwner) {
	t.Helper()
	var manifest struct {
		SchemaVersion int
		Objects       []networkFirewallObject
		Owners        []networkFirewallOwner
	}
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		t.Fatal(raw, err)
	}
	if manifest.SchemaVersion != 2 {
		t.Fatalf("manifest schemaVersion = %d, want 2", manifest.SchemaVersion)
	}
	objects := make(map[string]networkFirewallObject, len(manifest.Objects))
	for _, object := range manifest.Objects {
		objects[object.Kind+"/"+object.Name] = object
	}
	return objects, manifest.Owners
}

func firewallProjectionManifest(t *testing.T, input string, args ...string) (map[string]networkFirewallObject, []networkFirewallOwner) {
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

func podmanNetworkEntries(t *testing.T, input string, args ...string) []podman.NetworkUnit {
	t.Helper()
	raw := projectionOutput(t, 0, input, append([]string{"podman-networks"}, args...)...)
	var entries []podman.NetworkUnit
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

	zone := objects["zone/"+networkNameExpectation("z", "app")]
	if zone.Kind != "zone" || zone.Name != networkNameExpectation("z", "app") || zone.Interface != appmodel.BridgeName("app") {
		t.Fatalf("isolated zone = %+v", zone)
	}
	hostPolicy := objects["policy/"+networkNameExpectation("h", "app")]
	if hostPolicy.Target != "DROP" || hostPolicy.Priority != -50 || hostPolicy.Ingress != zone.Name ||
		hostPolicy.Egress != "HOST" || !slices.Equal(hostPolicy.Ports, [][2]string{{"53", "tcp"}, {"53", "udp"}, {"443", "tcp"}, {"443", "udp"}, {"8443", "tcp"}, {"8443", "udp"}}) {
		t.Fatalf("isolated host policy = %+v", hostPolicy)
	}
	worldPolicy := objects["policy/"+networkNameExpectation("w", "app")]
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
	routePolicy := objects["policy/"+networkNameExpectation("r", "app")]
	if routePolicy.Target != "DROP" || routePolicy.Priority != -50 || routePolicy.Ingress != "HOST" ||
		routePolicy.Egress != zone.Name || !slices.Equal(routePolicy.Ports, [][2]string{{"9443", "tcp"}}) {
		t.Fatalf("isolated route policy = %+v", routePolicy)
	}
	listenerPolicy := objects["policy/"+networkNameExpectation("i", "app")]
	if listenerPolicy.Target != "DROP" || listenerPolicy.Priority != -50 || listenerPolicy.Ingress != "public" ||
		listenerPolicy.Egress != zone.Name || !slices.Equal(listenerPolicy.Ports, [][2]string{{"18443", "tcp"}}) {
		t.Fatalf("isolated listener policy = %+v", listenerPolicy)
	}
	sessionZone := objects["zone/"+networkNameExpectation("z", "agent")]
	sessionWorld := objects["policy/"+networkNameExpectation("w", "agent")]
	if sessionZone.Kind != "zone" || sessionWorld.Target != "DROP" || sessionWorld.Egress != "ANY" ||
		len(sessionWorld.RichRules) != 0 {
		t.Fatalf("session projection = %+v %+v", sessionZone, sessionWorld)
	}
	aggregate := objects["policy/"+networkNameExpectation("i", ":host-listeners")]
	if aggregate.Target != "CONTINUE" || aggregate.Priority != -50 || aggregate.Ingress != "public" ||
		aggregate.Egress != "HOST" || !slices.Equal(aggregate.Ports, [][2]string{{"8443", "tcp"}}) ||
		!slices.Equal(aggregate.ForwardPorts, [][3]string{{"8444", "tcp", "8443"}}) {
		t.Fatalf("host listener policy = %+v", aggregate)
	}
	remote := objects["policy/"+networkNameExpectation("m", "remote-admin")]
	if remote.Target != "CONTINUE" || remote.Priority != -300 || remote.Ingress != "public" || remote.Egress != "HOST" ||
		!slices.Equal(remote.Ports, [][2]string{{"22", "tcp"}, {"80", "tcp"}, {"443", "tcp"}, {"443", "udp"}, {"5353", "udp"}}) {
		t.Fatalf("remote-admin policy = %+v", remote)
	}
	for _, target := range []string{"off", "9999"} {
		if strings.Contains(fmt.Sprint(objects), target) {
			t.Fatalf("disabled service leaked into the projection: %v", objects)
		}
	}
	for _, owner := range []networkFirewallOwner{
		{"_remote-admin", "policies/" + networkNameExpectation("m", "remote-admin")},
		{"agent", "zones/" + networkNameExpectation("z", "agent")},
		{"agent", "policies/" + networkNameExpectation("h", "agent")},
		{"agent", "policies/" + networkNameExpectation("w", "agent")},
		{"app", "zones/" + networkNameExpectation("z", "app")},
		{"app", "policies/" + networkNameExpectation("h", "app")},
		{"_default-network", "zones/" + networkDefaultZone},
		{"app", "policies/" + networkNameExpectation("w", "app")},
		{"app", "policies/" + networkNameExpectation("r", "app")},
		{"app", "policies/" + networkNameExpectation("i", "app")},
		{"portal", "policies/" + networkNameExpectation("i", ":host-listeners")},
	} {
		if !slices.Contains(owners, owner) {
			t.Fatalf("owners missing %+v: %+v", owner, owners)
		}
	}
	if !slices.IsSortedFunc(owners, func(a, b networkFirewallOwner) int {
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
	remote := networkNameExpectation("m", "remote-admin")
	appZone := "zone/" + networkNameExpectation("z", "app")

	objects, owners := firewallProjectionManifest(t, effective, "--scope", "remote")
	if len(objects) != 4 || objects["policy/"+remote].Kind != "policy" || objects["zone/"+networkDefaultZone].Interface != "podman0" ||
		!slices.Contains(owners, networkFirewallOwner{"_remote-admin", "policies/" + remote}) {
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
	if objects["policy/"+remote].Ingress != "trusted" || objects["policy/"+networkNameExpectation("i", "app")].Ingress != "trusted" ||
		objects["policy/"+networkNameExpectation("i", ":host-listeners")].Ingress != "trusted" {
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
		!strings.Contains(app.Source, "InterfaceName="+appmodel.BridgeName("app")+"\n") ||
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
	vrf := "nv2vrf" + appmodel.VLANKey("enp1s0", 42)[:7]
	if vlan.Reference != "nas-v2-net-vlan.network" || !strings.Contains(vlan.Source, "Options=vrf="+vrf+"\n") {
		t.Fatalf("VLAN network = %+v", vlan)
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
