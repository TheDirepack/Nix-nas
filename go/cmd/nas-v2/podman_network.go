package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

type podmanNetworkProjection struct {
	Reference string `json:"reference"`
	Owner     string `json:"owner"`
	Source    string `json:"source"`
}

func networkVRF(policy networkPolicy) (string, error) {
	if policy.VLANID == nil && policy.VLANParent == "" {
		return "", nil
	}
	if policy.VLANID == nil || policy.VLANParent == "" {
		return "", errors.New("network vlanId and vlanParent must be specified together")
	}
	if *policy.VLANID < 1 || *policy.VLANID > 4094 {
		return "", errors.New("network vlanId must be an integer from 1 through 4094")
	}
	if !inputrule.Interface(policy.VLANParent) {
		return "", errors.New("network vlanParent is not a safe interface name")
	}
	return "nv2vrf" + vlanKey(policy.VLANParent, *policy.VLANID)[:7], nil
}

func podmanNetworkRef(id string, service networkService, policy networkPolicy, vrf string, firewalld bool) (string, error) {
	switch policy.mode() {
	case "none":
		if len(service.Routes) != 0 || len(service.Listeners) != 0 {
			return "", fmt.Errorf("service %q network=none cannot expose listeners/routes", id)
		}
		if len(policy.AllowedHostPorts) != 0 || len(policy.AllowedEgress) != 0 || policy.LanAccess || vrf != "" {
			return "", fmt.Errorf("service %q network=none cannot contain network exceptions", id)
		}
		return "none", nil
	case "host":
		if policy.defaultEgress() != "allow" || len(policy.AllowedHostPorts) != 0 ||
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
		if !firewalld && policy.needsIsolationFirewall(service) {
			return "", fmt.Errorf("isolated service %q requires the V2 firewalld policy projection in the same apply transaction", id)
		}
		prefix := "nas-v2-net-"
		if service.Workload.Kind == "session" {
			prefix = "nas-v2-snet-"
		}
		return prefix + id + ".network", nil
	default:
		return "", fmt.Errorf("unsupported network mode %q", policy.mode())
	}
}

// blackholeDNS is a loopback address on which nothing answers.
const blackholeDNS = "127.200.0.53"

func podmanNetworkUnit(id, owner, name, vrf string, service networkService, policy networkPolicy) string {
	published := len(service.Routes) != 0 || len(service.Listeners) != 0
	restricted := !policy.externallyRoutable()
	var unit strings.Builder
	fmt.Fprintf(&unit, "[Unit]\nDescription=Managed Services V2 isolated network for %s\nPartOf=%s\n\n", id, owner)
	fmt.Fprintf(&unit, "[Network]\nNetworkName=%s\nInterfaceName=%s\nDriver=bridge\nInternal=%t\nOptions=isolate=strict\n",
		name, bridgeName(id), restricted && !published)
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

func projectPodmanNetworks(effective networkEffective, firewalld bool) ([]podmanNetworkProjection, error) {
	networks := []podmanNetworkProjection{}
	for _, id := range effective.serviceIDs() {
		service := effective.Services[id]
		if !workloadrule.ManagedBridge(networkEnabled(service.Managed), service.Runtime.Type) {
			continue
		}
		if !routerule.ValidID(id) {
			return nil, fmt.Errorf("invalid V2 service ID %q", id)
		}
		policy, err := effective.policy(service)
		if err != nil {
			return nil, err
		}
		vrf, err := networkVRF(policy)
		if err != nil {
			return nil, err
		}
		// A disabled application keeps its stopped container unit, and Quadlet
		// rejects a container whose network unit is missing. Nothing starts the
		// network, so it needs no firewall policy.
		reference, err := podmanNetworkRef(id, service, policy, vrf, firewalld || !networkEnabled(service.Enabled))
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
		if !serviceOrTarget(owner) {
			return nil, fmt.Errorf("isolated container service %q has an invalid owner unit", id)
		}
		networks = append(networks, podmanNetworkProjection{
			Reference: reference, Owner: owner, Source: podmanNetworkUnit(id, owner, name, vrf, service, policy),
		})
	}
	return networks, nil
}

func runPodmanNetworks(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("podman-networks", flag.ContinueOnError)
	flags.SetOutput(stderr)
	firewalld := flags.Bool("firewalld", true, "firewalld policy is active for this transaction")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	state, err := readNetworkEffective(input)
	if err == nil {
		var result []podmanNetworkProjection
		result, err = projectPodmanNetworks(state, *firewalld)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(result)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
