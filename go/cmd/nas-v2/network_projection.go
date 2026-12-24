package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

type networkPolicy struct {
	vlanPolicy
	Mode, OutboundDefault string
	LanAccess             bool
	AllowedHostPorts      []int
	AllowedEgress         []struct {
		CIDR  string
		Ports []int
	}
}

type networkListener struct {
	Protocol      string
	RuntimeTarget string
	Firewall      *bool
	TargetPort    *int
	Exposure      struct {
		Port, Start, End *int
	}
}

type networkRoute struct {
	RuntimeTarget string
	Target        struct {
		Type, Host string
		Port       int
	}
}

type networkService struct {
	Enabled, Managed *bool
	Network          networkPolicy
	NetworkProfile   string
	Runtime          struct{ Type string }
	Workload         struct{ Kind string }
	Listeners        map[string]networkListener
	Routes           map[string]networkRoute
}

type networkEffective struct {
	NetworkProfiles map[string]networkPolicy
	Services        map[string]networkService
	Derived         struct {
		Runtime map[string]struct{ OwnerUnit string }
	}
}

func (effective networkEffective) policy(service networkService) (networkPolicy, error) {
	if service.NetworkProfile == "" {
		return service.Network, nil
	}
	policy, found := effective.NetworkProfiles[service.NetworkProfile]
	if !found {
		return networkPolicy{}, errors.New("compiled network profile is missing")
	}
	return policy, nil
}

func (policy networkPolicy) mode() string {
	return cmp.Or(policy.Mode, "host")
}

func (policy networkPolicy) defaultEgress() string {
	return cmp.Or(policy.OutboundDefault, "allow")
}

func (policy networkPolicy) externallyRoutable() bool {
	return policy.defaultEgress() == "allow" || policy.LanAccess || len(policy.AllowedEgress) != 0
}

func (policy networkPolicy) needsIsolationFirewall(service networkService) bool {
	return policy.defaultEgress() != "deny" || policy.LanAccess || len(policy.AllowedEgress) != 0 ||
		len(policy.AllowedHostPorts) != 0 || len(service.Routes) != 0 || len(service.Listeners) != 0
}

func networkEnabled(flag *bool) bool {
	return flag == nil || *flag
}

func (effective networkEffective) requiresFirewall() (bool, error) {
	for _, id := range effective.serviceIDs() {
		service := effective.Services[id]
		if !networkEnabled(service.Enabled) {
			continue
		}
		policy, err := effective.policy(service)
		if err != nil {
			return false, err
		}
		switch policy.mode() {
		case "isolated":
			if networkEnabled(service.Managed) && policy.needsIsolationFirewall(service) {
				return true, nil
			}
		case "host":
			for _, listener := range service.Listeners {
				if networkEnabled(listener.Firewall) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func firewallName(kind, id string) string {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(id)))
	return "nv2" + kind + digest[:12]
}

func bridgeName(id string) string {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(id)))
	return "nv2" + digest[:11]
}

type nativePolicy struct {
	Kind         string              `json:"kind"`
	Name         string              `json:"name"`
	Target       string              `json:"target"`
	Priority     int                 `json:"priority"`
	Ingress      string              `json:"ingress"`
	Egress       string              `json:"egress"`
	Ports        [][2]string         `json:"ports"`
	ForwardPorts [][3]string         `json:"forwardPorts"`
	RichRules    []map[string]string `json:"richRules"`
}

func projectedPolicy(name, target string, priority int, ingress, egress string) nativePolicy {
	return nativePolicy{Kind: "policy", Name: name, Target: target, Priority: priority, Ingress: ingress, Egress: egress,
		Ports: [][2]string{}, ForwardPorts: [][3]string{}, RichRules: []map[string]string{}}
}

type nativeOwner struct {
	Service string `json:"service"`
	Target  string `json:"target"`
}

type nativeFirewallManifest struct {
	SchemaVersion int           `json:"schemaVersion"`
	Objects       []any         `json:"objects"`
	Owners        []nativeOwner `json:"owners"`
}

type nativeFirewallProjection struct {
	objects map[string]any
	owners  []nativeOwner
}

func (projection *nativeFirewallProjection) add(owner, target string, object any) error {
	if _, present := projection.objects[target]; present {
		return fmt.Errorf("duplicate generated firewalld target %q", target)
	}
	projection.objects[target] = object
	projection.owners = append(projection.owners, nativeOwner{owner, target})
	return nil
}

func (projection *nativeFirewallProjection) addZone(owner, name, bridge string) error {
	return projection.add(owner, "zones/"+name, map[string]string{"kind": "zone", "name": name, "interface": bridge})
}

func (projection *nativeFirewallProjection) addPolicy(owner string, policy nativePolicy) error {
	return projection.add(owner, "policies/"+policy.Name, policy)
}

var remoteAdminPolicy = firewallName("m", "remote-admin")

// Podman's own network, which no application of V2 uses. No service ID starts
// with a colon.
const (
	defaultNetworkID     = ":default-network"
	defaultNetworkBridge = "podman0"
)

var defaultNetworkZone = firewallName("z", defaultNetworkID)

// addDefaultNetwork lets image builds and containers that an administrator
// starts by hand reach the internet, and Podman's resolver on the bridge.
func (projection *nativeFirewallProjection) addDefaultNetwork() error {
	const owner = "_default-network"
	if err := projection.addZone(owner, defaultNetworkZone, defaultNetworkBridge); err != nil {
		return err
	}
	host := projectedPolicy(firewallName("h", defaultNetworkID), "DROP", -50, defaultNetworkZone, firewallrule.HostZone)
	host.Ports = [][2]string{{"53", "tcp"}, {"53", "udp"}}
	if err := projection.addPolicy(owner, host); err != nil {
		return err
	}
	world := outboundPolicy(firewallName("w", defaultNetworkID), defaultNetworkZone, nil, firewallrule.Reach(true, false))
	return projection.addPolicy(owner, world)
}

// outboundPolicy covers every port of the host. A home router is both the
// internet and the local network, so only the address tells them apart.
func outboundPolicy(name, zone string, allowed []map[string]string, reach firewallrule.Egress) nativePolicy {
	policy := projectedPolicy(name, reach.Target, 50, zone, "ANY")
	policy.RichRules = append(policy.RichRules, allowed...)
	if reach.LocalRule != "" {
		for _, block := range firewallrule.LocalBlocks() {
			policy.RichRules = append(policy.RichRules, map[string]string{"action": reach.LocalRule, "family": "ipv4",
				"destination": fmt.Sprintf("%d.%d.%d.0/%d", block.A, block.B, block.C, block.Bits)})
		}
	}
	if reach.RefuseIPv6 {
		policy.RichRules = append(policy.RichRules, map[string]string{"action": "drop", "family": "ipv6", "destination": "::/0"})
	}
	return policy
}

// addAppliance projects what does not depend on the applications.
func (projection *nativeFirewallProjection) addAppliance(lanZone string) error {
	if err := projection.addRemoteAdmin(lanZone); err != nil {
		return err
	}
	return projection.addDefaultNetwork()
}

// addRemoteAdmin keeps the management ports reachable from the LAN ahead of
// every policy that application listeners project.
func (projection *nativeFirewallProjection) addRemoteAdmin(lanZone string) error {
	remote := projectedPolicy(remoteAdminPolicy, firewallrule.AdminTarget, firewallrule.AdminPriority, lanZone, firewallrule.HostZone)
	for _, port := range firewallrule.ManagementPorts() {
		remote.Ports = append(remote.Ports, [2]string{strconv.Itoa(port.First), port.Protocol})
	}
	return projection.addPolicy("_remote-admin", remote)
}

func (projection *nativeFirewallProjection) output() nativeFirewallManifest {
	result := nativeFirewallManifest{SchemaVersion: 2, Objects: make([]any, 0, len(projection.objects)), Owners: projection.owners}
	for _, name := range slices.Sorted(maps.Keys(projection.objects)) {
		result.Objects = append(result.Objects, projection.objects[name])
	}
	slices.SortFunc(result.Owners, func(a, b nativeOwner) int {
		return cmp.Or(cmp.Compare(a.Service, b.Service), cmp.Compare(a.Target, b.Target))
	})
	return result
}

func parseNetworkCIDR(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err == nil {
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(raw)
	if err != nil || address.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid allowedEgress CIDR %q", raw)
	}
	return netip.PrefixFrom(address, address.BitLen()), nil
}

func egressRules(policy networkPolicy) ([]map[string]string, error) {
	rules := []map[string]string{}
	for _, allowed := range policy.AllowedEgress {
		prefix, err := parseNetworkCIDR(allowed.CIDR)
		if err != nil {
			return nil, err
		}
		family := "ipv6"
		if prefix.Addr().Is4() {
			family = "ipv4"
		}
		destination := prefix.String()
		if len(allowed.Ports) == 0 {
			rules = append(rules, map[string]string{"action": "accept", "family": family, "destination": destination})
			continue
		}
		for _, port := range uniquePorts(allowed.Ports) {
			if port < 1 || port > 65535 {
				return nil, errors.New("allowedEgress ports are invalid")
			}
			for _, protocol := range []string{"tcp", "udp"} {
				rules = append(rules, map[string]string{"action": "accept", "family": family, "destination": destination,
					"port": strconv.Itoa(port), "protocol": protocol})
			}
		}
	}
	return rules, nil
}

func uniquePorts(ports []int) []int {
	if ports == nil {
		return nil
	}
	unique := make([]int, len(ports))
	copy(unique, ports)
	sort.Ints(unique)
	n := 0
	for _, port := range unique {
		if n == 0 || unique[n-1] != port {
			unique[n] = port
			n++
		}
	}
	return unique[:n]
}

func (listener networkListener) port() (string, error) {
	var port string
	if listener.Exposure.Port != nil {
		port = strconv.Itoa(*listener.Exposure.Port)
	} else if listener.Exposure.Start != nil && listener.Exposure.End != nil {
		port = fmt.Sprintf("%d-%d", *listener.Exposure.Start, *listener.Exposure.End)
	}
	parsed, err := firewallrule.ParsePort(port, listener.Protocol)
	if err != nil {
		return "", errors.New("compiled listener exposure or protocol is invalid")
	}
	if firewallrule.ClaimsManagement(parsed.First, parsed.Last, parsed.Protocol) {
		return "", fmt.Errorf("listener port %s/%s belongs to the appliance management plane", port, listener.Protocol)
	}
	return port, nil
}

func uniquePortPairs(ports [][2]string) [][2]string {
	if len(ports) < 2 {
		return ports
	}
	result := slices.Clone(ports)
	slices.SortFunc(result, func(a, b [2]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
	})
	return slices.Compact(result)
}

func (service networkService) firewallListeners(host bool) ([][2]string, [][3]string, error) {
	ports := [][2]string{}
	forwards := [][3]string{}
	for _, listener := range service.Listeners {
		if !networkEnabled(listener.Firewall) {
			continue
		}
		port, err := listener.port()
		if err != nil {
			return nil, nil, err
		}
		if listener.TargetPort != nil {
			if listener.Exposure.Port == nil {
				return nil, nil, errors.New("listener targetPort is valid only with a single exposed port")
			}
			if *listener.TargetPort < 1 || *listener.TargetPort > 65535 {
				return nil, nil, errors.New("listener targetPort is invalid")
			}
			if !host {
				// Podman redirects before the forward policy, which sees the container port.
				ports = append(ports, [2]string{strconv.Itoa(*listener.TargetPort), listener.Protocol})
				continue
			}
			if firewallrule.ClaimsManagement(*listener.TargetPort, *listener.TargetPort, listener.Protocol) {
				return nil, nil, fmt.Errorf("listener targetPort %d/%s belongs to the appliance management plane", *listener.TargetPort, listener.Protocol)
			}
			if *listener.TargetPort != *listener.Exposure.Port {
				forwards = append(forwards, [3]string{port, listener.Protocol, strconv.Itoa(*listener.TargetPort)})
				continue
			}
		}
		ports = append(ports, [2]string{port, listener.Protocol})
	}
	return uniquePortPairs(ports), forwards, nil
}

func (service networkService) firewallRoutes() ([][2]string, error) {
	ports := [][2]string{}
	for _, id := range service.routeIDs() {
		target := service.Routes[id].Target
		if target.Type == "unix-http" {
			return nil, fmt.Errorf("isolated container route %q cannot use a host Unix-socket target", id)
		}
		if target.Port < 1 || target.Port > 65535 {
			return nil, fmt.Errorf("compiled route %q is missing a TCP port", id)
		}
		// Podman redirects the publication before the policy sees the packet.
		ports = append(ports, [2]string{strconv.Itoa(target.Port), "tcp"})
	}
	return uniquePortPairs(ports), nil
}

func (projection *nativeFirewallProjection) serveIsolated(id, lanZone string, service networkService, policy networkPolicy) error {
	if !networkEnabled(service.Managed) {
		return fmt.Errorf("unmanaged isolated service %q has no V2-owned bridge to receive firewalld policy", id)
	}
	if !workloadrule.ManagedBridge(true, service.Runtime.Type) {
		return fmt.Errorf("isolated service %q requires a runtime with a stable V2 bridge", id)
	}
	listeners, _, err := service.firewallListeners(false)
	if err != nil {
		return err
	}
	routes, err := service.firewallRoutes()
	if err != nil {
		return err
	}
	rules, err := egressRules(policy)
	if err != nil {
		return err
	}
	zone := firewallName("z", id)
	if err := projection.addZone(id, zone, bridgeName(id)); err != nil {
		return err
	}
	host := projectedPolicy(firewallName("h", id), "DROP", -50, zone, "HOST")
	allowed := policy.AllowedHostPorts
	if policy.externallyRoutable() || service.Runtime.Type == "compose" {
		// Podman's resolver answers on the bridge address of the host.
		allowed = append([]int{53}, allowed...)
	}
	for _, port := range uniquePorts(allowed) {
		if port < 1 || port > 65535 {
			return errors.New("allowedHostPorts values are invalid")
		}
		host.Ports = append(host.Ports, [2]string{strconv.Itoa(port), "tcp"}, [2]string{strconv.Itoa(port), "udp"})
	}
	reach := firewallrule.Reach(policy.defaultEgress() == "allow", policy.LanAccess)
	policies := []nativePolicy{host, outboundPolicy(firewallName("w", id), zone, rules, reach)}
	if len(routes) != 0 {
		route := projectedPolicy(firewallName("r", id), "DROP", -50, "HOST", zone)
		route.Ports = routes
		policies = append(policies, route)
	}
	if len(listeners) != 0 {
		listener := projectedPolicy(firewallName("i", id), "DROP", -50, lanZone, zone)
		listener.Ports = listeners
		policies = append(policies, listener)
	}
	for _, projected := range policies {
		if err := projection.addPolicy(id, projected); err != nil {
			return err
		}
	}
	return nil
}

func (projection *nativeFirewallProjection) serveApplications(effective networkEffective, lanZone string) error {
	// CONTINUE leaves the other ports to the zone, which rejects what it does
	// not list. DROP would close ports that only the zone opens, such as NUT.
	host := projectedPolicy(firewallName("i", ":host-listeners"), "CONTINUE", -50, lanZone, "HOST")
	var owners []string
	for _, id := range effective.serviceIDs() {
		service := effective.Services[id]
		if !networkEnabled(service.Enabled) {
			continue
		}
		policy, err := effective.policy(service)
		if err != nil {
			return err
		}
		switch policy.mode() {
		case "isolated":
			if err := projection.serveIsolated(id, lanZone, service, policy); err != nil {
				return err
			}
		case "host":
			ports, forwards, err := service.firewallListeners(true)
			if err != nil {
				return err
			}
			if len(ports)+len(forwards) != 0 {
				host.Ports = append(host.Ports, ports...)
				host.ForwardPorts = append(host.ForwardPorts, forwards...)
				owners = append(owners, id)
			}
		case "none":
			ports, _, err := service.firewallListeners(false)
			if err != nil {
				return err
			}
			if len(ports) != 0 {
				return fmt.Errorf("network=none service %q cannot expose listeners", id)
			}
		default:
			return fmt.Errorf("unsupported network mode %q", policy.mode())
		}
	}
	if len(owners) == 0 {
		return nil
	}
	host.Ports = uniquePortPairs(host.Ports)
	slices.SortFunc(host.ForwardPorts, func(a, b [3]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]), cmp.Compare(a[2], b[2]))
	})
	host.ForwardPorts = slices.Compact(host.ForwardPorts)
	target := "policies/" + host.Name
	if err := projection.add(owners[0], target, host); err != nil {
		return err
	}
	for _, owner := range owners[1:] {
		projection.owners = append(projection.owners, nativeOwner{owner, target})
	}
	return nil
}

func readNetworkEffective(input io.Reader) (networkEffective, error) {
	var state networkEffective
	const maxBytes = 64 << 20
	raw, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil || len(raw) > maxBytes || json.Unmarshal(raw, &state) != nil || state.Services == nil {
		return networkEffective{}, errors.New("compiled effective state is missing or has invalid services")
	}
	return state, nil
}

func runFirewallProject(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("firewall-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	lan := flags.String("lan-zone", "public", "firewalld LAN zone")
	scope := flags.String("scope", "all", "output scope: all, remote, applications, or required")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	if !firewallZone(*lan) {
		fmt.Fprintf(stderr, "unsafe firewalld LAN zone name %q\n", *lan)
		return 2
	}
	var result any
	var err error
	switch *scope {
	case "required":
		var state networkEffective
		state, err = readNetworkEffective(input)
		if err == nil {
			result, err = state.requiresFirewall()
		}
	case "all", "remote", "applications":
		projection := nativeFirewallProjection{objects: map[string]any{}, owners: []nativeOwner{}}
		if *scope != "applications" {
			err = projection.addAppliance(*lan)
		}
		if err == nil && *scope != "remote" {
			var state networkEffective
			state, err = readNetworkEffective(input)
			if err == nil {
				err = projection.serveApplications(state, *lan)
			}
		}
		result = projection.output()
	default:
		err = errors.New("invalid firewall projection scope")
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func (effective networkEffective) serviceIDs() (keys []string) {
	for key := range effective.Services {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (service networkService) listenerIDs() (keys []string) {
	for key := range service.Listeners {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (service networkService) routeIDs() (keys []string) {
	for key := range service.Routes {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
