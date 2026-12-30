package firewalld

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

func SafeZone(name string) bool {
	return inputrule.Word(name, inputrule.AlnumUnder, inputrule.ZoneBytes, 17)
}

func objectName(kind, id string) string {
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(id)))
	return "nv2" + kind + digest[:12]
}

type policyObject struct {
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

func projectedPolicy(name, target string, priority int, ingress, egress string) policyObject {
	return policyObject{Kind: "policy", Name: name, Target: target, Priority: priority, Ingress: ingress, Egress: egress,
		Ports: [][2]string{}, ForwardPorts: [][3]string{}, RichRules: []map[string]string{}}
}

type Owner struct {
	Service string `json:"service"`
	Target  string `json:"target"`
}

type manifestFile struct {
	SchemaVersion int     `json:"schemaVersion"`
	Objects       []any   `json:"objects"`
	Owners        []Owner `json:"owners"`
}

type Projection struct {
	objects map[string]any
	owners  []Owner
}

func New() Projection {
	return Projection{objects: map[string]any{}, owners: []Owner{}}
}

func (projection *Projection) add(owner, target string, object any) error {
	if _, present := projection.objects[target]; present {
		return fmt.Errorf("duplicate generated firewalld target %q", target)
	}
	projection.objects[target] = object
	projection.owners = append(projection.owners, Owner{owner, target})
	return nil
}

func (projection *Projection) addZone(owner, name, bridge string) error {
	return projection.add(owner, "zones/"+name, map[string]string{"kind": "zone", "name": name, "interface": bridge})
}

func (projection *Projection) addPolicy(owner string, policy policyObject) error {
	return projection.add(owner, "policies/"+policy.Name, policy)
}

var remoteAdminPolicy = objectName("m", "remote-admin")

// Podman's own network, which no application of V2 uses. No service ID starts
// with a colon.
const (
	defaultNetworkID     = ":default-network"
	defaultNetworkBridge = "podman0"
)

var defaultNetworkZone = objectName("z", defaultNetworkID)

// addDefaultNetwork lets image builds and containers that an administrator
// starts by hand reach the internet, and Podman's resolver on the bridge.
func (projection *Projection) addDefaultNetwork() error {
	const owner = "_default-network"
	if err := projection.addZone(owner, defaultNetworkZone, defaultNetworkBridge); err != nil {
		return err
	}
	host := projectedPolicy(objectName("h", defaultNetworkID), "DROP", -50, defaultNetworkZone, firewallrule.HostZone)
	host.Ports = [][2]string{{"53", "tcp"}, {"53", "udp"}}
	if err := projection.addPolicy(owner, host); err != nil {
		return err
	}
	world := outboundPolicy(objectName("w", defaultNetworkID), defaultNetworkZone, nil, firewallrule.Reach(true, false))
	return projection.addPolicy(owner, world)
}

// outboundPolicy covers every port of the host. A home router is both the
// internet and the local network, so only the address tells them apart.
func outboundPolicy(name, zone string, allowed []map[string]string, reach firewallrule.Egress) policyObject {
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

// AddAppliance projects what does not depend on the applications.
func (projection *Projection) AddAppliance(lanZone string) error {
	if err := projection.addRemoteAdmin(lanZone); err != nil {
		return err
	}
	return projection.addDefaultNetwork()
}

// addRemoteAdmin keeps the management ports reachable from the LAN ahead of
// every policy that application listeners project.
func (projection *Projection) addRemoteAdmin(lanZone string) error {
	remote := projectedPolicy(remoteAdminPolicy, firewallrule.AdminTarget, firewallrule.AdminPriority, lanZone, firewallrule.HostZone)
	for _, port := range firewallrule.ManagementPorts() {
		remote.Ports = append(remote.Ports, [2]string{strconv.Itoa(port.First), port.Protocol})
	}
	return projection.addPolicy("_remote-admin", remote)
}

func (projection *Projection) Manifest() manifestFile {
	result := manifestFile{SchemaVersion: 2, Objects: make([]any, 0, len(projection.objects)), Owners: projection.owners}
	for _, name := range slices.Sorted(maps.Keys(projection.objects)) {
		result.Objects = append(result.Objects, projection.objects[name])
	}
	slices.SortFunc(result.Owners, func(a, b Owner) int {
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

func egressRules(policy appmodel.NetworkPolicy) ([]map[string]string, error) {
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

func firewallListeners(service appmodel.NetworkService, network string, host bool) ([][2]string, [][3]string, error) {
	ports := [][2]string{}
	forwards := [][3]string{}
	for _, listener := range service.Listeners {
		if !listener.OpenOn(network) {
			continue
		}
		port, err := listener.Port()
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
	return appmodel.UniquePortPairs(ports), forwards, nil
}

func firewallRoutes(service appmodel.NetworkService) ([][2]string, error) {
	ports := [][2]string{}
	for _, id := range service.RouteIDs() {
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
	return appmodel.UniquePortPairs(ports), nil
}

func (projection *Projection) serveIsolated(id, lanZone string, service appmodel.NetworkService, policy appmodel.NetworkPolicy) error {
	if !appmodel.Enabled(service.Managed) {
		return fmt.Errorf("unmanaged isolated service %q has no V2-owned bridge to receive firewalld policy", id)
	}
	if !workloadrule.ManagedBridge(true, service.Runtime.Type) {
		return fmt.Errorf("isolated service %q requires a runtime with a stable V2 bridge", id)
	}
	// Podman redirects a listener before a policy sees its clients, so this
	// admits only those that open the port of the container itself. Published
	// decides about the rest, for every network.
	listeners, _, err := firewallListeners(service, appmodel.LAN, false)
	if err != nil {
		return err
	}
	routes, err := firewallRoutes(service)
	if err != nil {
		return err
	}
	rules, err := egressRules(policy)
	if err != nil {
		return err
	}
	zone := objectName("z", id)
	if err := projection.addZone(id, zone, appmodel.BridgeName(id)); err != nil {
		return err
	}
	host := projectedPolicy(objectName("h", id), "DROP", -50, zone, "HOST")
	allowed := policy.AllowedHostPorts
	if policy.ExternallyRoutable() || service.Runtime.Type == "compose" || service.Connected() {
		// Podman's resolver answers on the bridge address of the host.
		allowed = append([]int{53}, allowed...)
	}
	for _, port := range uniquePorts(allowed) {
		if port < 1 || port > 65535 {
			return errors.New("allowedHostPorts values are invalid")
		}
		if firewallrule.ClaimsSensitive(port, port, "tcp") || firewallrule.ClaimsSensitive(port, port, "udp") {
			return errors.New("allowedHostPorts may not include ssh, mDNS or Caddy private doors")
		}
		host.Ports = append(host.Ports, [2]string{strconv.Itoa(port), "tcp"}, [2]string{strconv.Itoa(port), "udp"})
	}
	reach := firewallrule.Reach(policy.DefaultEgress() == "allow", policy.LanAccess)
	policies := []policyObject{host, outboundPolicy(objectName("w", id), zone, rules, reach)}
	if len(routes) != 0 {
		route := projectedPolicy(objectName("r", id), "DROP", -50, "HOST", zone)
		route.Ports = routes
		policies = append(policies, route)
	}
	if len(listeners) != 0 {
		listener := projectedPolicy(objectName("i", id), "DROP", -50, lanZone, zone)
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

func networkPolicyName(name string) string { return objectName("m", ":network:"+name) }

// addNetwork opens the part of the management plane that the administrator
// allowed on a network, and the door of Caddy if something is served there.
func (projection *Projection) addNetwork(name string, network firewallrule.Network, web bool) error {
	policy := projectedPolicy(networkPolicyName(name), firewallrule.AdminTarget, firewallrule.AdminPriority, network.Zone, firewallrule.HostZone)
	if network.SSH {
		policy.Ports = [][2]string{{"22", "tcp"}}
	}
	if web {
		policy.ForwardPorts = [][3]string{{"443", "tcp", strconv.Itoa(firewallrule.Door(network.ID))}}
	}
	return projection.addPolicy("_network-"+name, policy)
}

func (projection *Projection) AddApplications(effective appmodel.Network, lanZone string) error {
	if err := projection.addHostListeners(effective, appmodel.LAN, objectName("i", ":host-listeners"), lanZone); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(effective.Derived.Networks)) {
		network := effective.Derived.Networks[name]
		if err := projection.addNetwork(name, network, effective.ServesWeb(name)); err != nil {
			return err
		}
		if err := projection.addHostListeners(effective, name, objectName("i", ":host-listeners:"+name), network.Zone); err != nil {
			return err
		}
	}
	if err := projection.addSignIn(effective); err != nil {
		return err
	}
	enabled := func(service appmodel.NetworkService) bool { return appmodel.Enabled(service.Enabled) }
	for _, creator := range effective.CreationNetworks(enabled) {
		if err := projection.addInterfaces(creator, appmodel.CreationKey(creator)); err != nil {
			return err
		}
	}
	for _, id := range effective.ServiceIDs() {
		service := effective.Services[id]
		if !appmodel.Enabled(service.Enabled) {
			continue
		}
		policy, err := effective.Policy(service)
		if err != nil {
			return err
		}
		switch policy.EffectiveMode() {
		case "isolated":
			if err := projection.serveIsolated(id, lanZone, service, policy); err != nil {
				return err
			}
			if len(service.Interfaces) != 0 {
				if err := projection.addInterfaces(id, id); err != nil {
					return err
				}
			}
		case "host":
		case "none":
			if slices.ContainsFunc(slices.Collect(maps.Values(service.Listeners)), func(listener appmodel.Listener) bool {
				return appmodel.Enabled(listener.Firewall)
			}) {
				return fmt.Errorf("network=none service %q cannot expose listeners", id)
			}
		default:
			return fmt.Errorf("unsupported network mode %q", policy.EffectiveMode())
		}
	}
	return nil
}

// addHostListeners opens the ports of applications on the network of the host to
// the clients of one network.
func (projection *Projection) addHostListeners(effective appmodel.Network, network, name, zone string) error {
	// CONTINUE leaves the other ports to the zone, which rejects what it does
	// not list. DROP would close ports that only the zone opens, such as NUT.
	host := projectedPolicy(name, "CONTINUE", -50, zone, firewallrule.HostZone)
	var owners []string
	for _, id := range effective.ServiceIDs() {
		service := effective.Services[id]
		policy, err := effective.Policy(service)
		if err != nil {
			return err
		}
		if !appmodel.Enabled(service.Enabled) || policy.EffectiveMode() != "host" {
			continue
		}
		ports, forwards, err := firewallListeners(service, network, true)
		if err != nil {
			return err
		}
		if len(ports)+len(forwards) != 0 {
			host.Ports = append(host.Ports, ports...)
			host.ForwardPorts = append(host.ForwardPorts, forwards...)
			owners = append(owners, id)
		}
	}
	if len(owners) == 0 {
		return nil
	}
	host.Ports = appmodel.UniquePortPairs(host.Ports)
	slices.SortFunc(host.ForwardPorts, func(a, b [3]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]), cmp.Compare(a[2], b[2]))
	})
	host.ForwardPorts = slices.Compact(host.ForwardPorts)
	target := "policies/" + host.Name
	if err := projection.add(owners[0], target, host); err != nil {
		return err
	}
	for _, owner := range owners[1:] {
		projection.owners = append(projection.owners, Owner{owner, target})
	}
	return nil
}
