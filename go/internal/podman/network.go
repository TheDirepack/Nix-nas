package podman

import (
	"fmt"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

type NetworkUnit struct {
	Reference string `json:"reference"`
	Owner     string `json:"owner"`
	Source    string `json:"source"`
}

func podmanNetworkRef(id string, service appmodel.NetworkService, policy appmodel.NetworkPolicy, vrf string, firewalld bool) (string, error) {
	switch policy.EffectiveMode() {
	case "none":
		if len(service.Routes) != 0 || len(service.Listeners) != 0 {
			return "", fmt.Errorf("service %q network=none cannot expose listeners/routes", id)
		}
		if len(policy.AllowedHostPorts) != 0 || len(policy.AllowedEgress) != 0 || policy.LanAccess || vrf != "" {
			return "", fmt.Errorf("service %q network=none cannot contain network exceptions", id)
		}
		return "none", nil
	case "host":
		if policy.DefaultEgress() != "allow" || len(policy.AllowedHostPorts) != 0 ||
			len(policy.AllowedEgress) != 0 || policy.LanAccess || vrf != "" {
			return "", fmt.Errorf("host-network service %q restrictions are not safely attributable to one workload", id)
		}
		return "host", nil
	case "isolated":
		if !workloadrule.ManagedBridge(true, service.Runtime.Type) {
			return "", fmt.Errorf("isolated service %q requires a runtime with a stable V2 bridge", id)
		}
		if service.Workload.Kind == "session" {
			if service.Runtime.Type != "oci" {
				return "", fmt.Errorf("session service %q requires direct OCI runtime", id)
			}
			if len(service.Routes) != 0 || len(service.Listeners) != 0 {
				return "", fmt.Errorf("session service %q cannot expose fixed routes/listeners", id)
			}
		}
		if !firewalld && policy.NeedsIsolationFirewall(service) {
			return "", fmt.Errorf("isolated service %q requires the V2 firewalld policy projection in the same apply transaction", id)
		}
		prefix := "nas-v2-net-"
		if service.Workload.Kind == "session" {
			prefix = "nas-v2-snet-"
		}
		return prefix + id + ".network", nil
	default:
		return "", fmt.Errorf("unsupported network mode %q", policy.EffectiveMode())
	}
}

// blackholeDNS is a loopback address on which nothing answers.
const blackholeDNS = "127.200.0.53"

func podmanNetworkUnit(id, owner, name, vrf string, service appmodel.NetworkService, policy appmodel.NetworkPolicy) string {
	published := len(service.Routes) != 0 || len(service.Listeners) != 0
	restricted := !policy.ExternallyRoutable()
	var unit strings.Builder
	fmt.Fprintf(&unit, "[Unit]\nDescription=Managed Services V2 isolated network for %s\nPartOf=%s\n\n", id, owner)
	fmt.Fprintf(&unit, "[Network]\nNetworkName=%s\nInterfaceName=%s\nDriver=bridge\nInternal=%t\nOptions=isolate=strict\n",
		name, appmodel.BridgeName(id), restricted && !published)
	if restricted && published {
		// Podman publishes no port of an internal network. firewalld stops the
		// traffic instead, and Podman's resolver gets no server to ask.
		fmt.Fprintf(&unit, "DNS=%s\n", blackholeDNS)
		if len(service.Listeners) == 0 {
			// Caddy is on the network itself. Clients of a listener are not.
			unit.WriteString("Options=no_default_route=true\n")
		}
	}
	if vrf != "" {
		// NMState creates the shared VRF before systemd reconciles the bridge.
		fmt.Fprintf(&unit, "Options=vrf=%s\n", vrf)
	}
	unit.WriteString("NetworkDeleteOnStop=true\n")
	return unit.String()
}

// interfaceNetworkUnit has no PartOf=: callers stay on the network while the
// target restarts, and it goes away with the last container. It names no DNS
// server, because Podman would ask that one for the callers' other names too. The
// dot in its name keeps it apart from the network of an application "ifc-...".
func interfaceNetworkUnit(id, description, name, bridge string) string {
	return fmt.Sprintf("[Unit]\nDescription=Managed Services V2 %s %s\nStopWhenUnneeded=yes\n\n"+
		"[Network]\nNetworkName=%s\nInterfaceName=%s\nDriver=bridge\nInternal=true\nOptions=isolate=strict\nNetworkDeleteOnStop=true\n",
		description, id, name, bridge)
}

// signInNetworkUnit has no DNS: containers know the one name from their hosts file.
func signInNetworkUnit() string {
	return fmt.Sprintf("[Unit]\nDescription=Managed Services V2 way of containers to Authentik\nStopWhenUnneeded=yes\n\n"+
		"[Network]\nNetworkName=%s\nInterfaceName=%s\nDriver=bridge\nInternal=true\nDisableDNS=true\nSubnet=%s\nGateway=%s\nOptions=isolate=strict\nNetworkDeleteOnStop=true\n",
		appmodel.SignInNetwork, appmodel.SignInBridge, appmodel.SignInSubnet, appmodel.SignInAddress)
}

func ProjectNetworks(effective appmodel.Network, firewalld bool) ([]NetworkUnit, error) {
	networks := []NetworkUnit{}
	for _, id := range effective.ServiceIDs() {
		service := effective.Services[id]
		if !workloadrule.ManagedBridge(appmodel.Enabled(service.Managed), service.Runtime.Type) {
			continue
		}
		if !routerule.ValidID(id) {
			return nil, fmt.Errorf("invalid V2 service ID %q", id)
		}
		policy, err := effective.Policy(service)
		if err != nil {
			return nil, err
		}
		// The VLAN of a disabled application has no parent interface yet.
		vrf := ""
		if appmodel.Enabled(service.Enabled) {
			if vrf, err = appmodel.VRF(policy); err != nil {
				return nil, err
			}
		}
		// A disabled application keeps its stopped container unit, and Quadlet
		// rejects a container whose network unit is missing. Nothing starts the
		// network, so it needs no firewall policy.
		reference, err := podmanNetworkRef(id, service, policy, vrf, firewalld || !appmodel.Enabled(service.Enabled))
		if err != nil {
			return nil, err
		}
		if !strings.HasSuffix(reference, ".network") {
			continue
		}
		owner := effective.Derived.Runtime[id].OwnerUnit
		name := "nas-v2-" + id
		if service.Workload.Kind == "session" {
			name = "nas-v2-session-" + id
			owner = name + ".target"
		}
		if !appmodel.ServiceOrTarget(owner) {
			return nil, fmt.Errorf("isolated container service %q has an invalid owner unit", id)
		}
		networks = append(networks, NetworkUnit{
			Reference: reference, Owner: owner, Source: podmanNetworkUnit(id, owner, name, vrf, service, policy),
		})
		if len(service.Interfaces) != 0 {
			networks = append(networks, NetworkUnit{
				Reference: appmodel.InterfaceNetwork(id) + ".network", Owner: owner, Source: interfaceNetworkUnit(id, "interfaces of", "nas-v2.ifc-"+id, appmodel.InterfaceBridge(id)),
			})
		}
	}
	bridged := func(service appmodel.NetworkService) bool {
		return workloadrule.ManagedBridge(appmodel.Enabled(service.Managed), service.Runtime.Type)
	}
	for _, creator := range effective.CreationNetworks(bridged) {
		networks = append(networks, NetworkUnit{
			Reference: appmodel.CreationNetwork(creator) + ".network", Owner: "nas-protected-services.target",
			Source: interfaceNetworkUnit(creator, "applications created by", "nas-v2.own-"+creator, appmodel.InterfaceBridge(appmodel.CreationKey(creator))),
		})
	}
	for id, signIn := range effective.Derived.SignIns {
		if !signIn.Isolated || !appmodel.Enabled(effective.Services[id].Enabled) {
			continue
		}
		if !firewalld {
			return nil, fmt.Errorf("the sign-in of %q needs the V2 firewalld policy projection in the same apply transaction", id)
		}
		return append(networks, NetworkUnit{
			Reference: appmodel.SignInUnit, Owner: "nas-protected-services.target", Source: signInNetworkUnit(),
		}), nil
	}
	return networks, nil
}
