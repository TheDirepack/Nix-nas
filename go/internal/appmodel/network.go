package appmodel

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
)

type NetworkPolicy struct {
	VLANPolicy
	Mode, OutboundDefault string
	LanAccess             bool
	AllowedHostPorts      []int
	AllowedEgress         []struct {
		CIDR  string
		Ports []int
	}
}

type Listener struct {
	Protocol      string
	RuntimeTarget string
	Firewall      *bool
	TargetPort    *int
	Networks      []string
	Exposure      struct {
		Port, Start, End *int
	}
}

// LAN names the network of nas.trustedInterfaces, on which an application is
// published unless it lists others.
const LAN = "lan"

func publishedOn(networks []string, name string) bool {
	return slices.Contains(networks, name) || (len(networks) == 0 && name == LAN)
}

// OpenOn reports whether the firewall admits clients of a network to the listener.
func (listener Listener) OpenOn(network string) bool {
	return Enabled(listener.Firewall) && publishedOn(listener.Networks, network)
}

type ContainerRoute struct {
	RuntimeTarget string
	Networks      []string
	Target        struct {
		Type, Host string
		Port       int
	}
}

type NetworkService struct {
	Enabled, Managed *bool
	Network          NetworkPolicy
	NetworkProfile   string
	Runtime          struct{ Type string }
	Workload         struct{ Kind string }
	Listeners        map[string]Listener
	Routes           map[string]ContainerRoute
	Interfaces       map[string]Interface
	Connections      []Connection
	// Creator is the application that created this one.
	Creator string
	Grants  Grants
}

// Connected reports whether a service takes part in connections between applications.
func (service NetworkService) Connected() bool {
	return len(service.Interfaces)+len(service.Connections) != 0 || service.Creates()
}

type Network struct {
	NetworkProfiles map[string]NetworkPolicy
	Services        map[string]NetworkService
	Derived         struct {
		Runtime map[string]struct{ OwnerUnit string }
		// Networks are those beside the LAN.
		Networks map[string]firewallrule.Network
		SignIns  map[string]SignIn
	}
}

// ServesWeb reports whether Caddy has something to serve on a network.
func (effective Network) ServesWeb(name string) bool {
	for _, service := range effective.Services {
		for _, route := range service.Routes {
			if Enabled(service.Enabled) && publishedOn(route.Networks, name) {
				return true
			}
		}
	}
	return effective.Derived.Networks[name].Console
}

func (effective Network) Policy(service NetworkService) (NetworkPolicy, error) {
	if service.NetworkProfile == "" {
		return service.Network, nil
	}
	policy, found := effective.NetworkProfiles[service.NetworkProfile]
	if !found {
		return NetworkPolicy{}, errors.New("compiled network profile is missing")
	}
	return policy, nil
}

func (policy NetworkPolicy) EffectiveMode() string {
	return cmp.Or(policy.Mode, "host")
}

func (policy NetworkPolicy) DefaultEgress() string {
	return cmp.Or(policy.OutboundDefault, "allow")
}

func (policy NetworkPolicy) ExternallyRoutable() bool {
	return policy.DefaultEgress() == "allow" || policy.LanAccess || len(policy.AllowedEgress) != 0
}

func (policy NetworkPolicy) NeedsIsolationFirewall(service NetworkService) bool {
	return policy.DefaultEgress() != "deny" || policy.LanAccess || len(policy.AllowedEgress) != 0 ||
		len(policy.AllowedHostPorts) != 0 || len(service.Routes) != 0 || len(service.Listeners) != 0 || service.Connected()
}

// LeaveOut disables the applications that this apply leaves out, so that their
// networks do not stop the others.
func (effective Network) LeaveOut(skipped map[string]string) {
	for id := range skipped {
		if service, found := effective.Services[id]; found {
			service.Enabled = new(bool)
			effective.Services[id] = service
		}
	}
}

func Enabled(flag *bool) bool {
	return flag == nil || *flag
}

func (effective Network) RequiresFirewall() (bool, error) {
	for _, id := range effective.ServiceIDs() {
		service := effective.Services[id]
		if !Enabled(service.Enabled) {
			continue
		}
		policy, err := effective.Policy(service)
		if err != nil {
			return false, err
		}
		switch policy.EffectiveMode() {
		case "isolated":
			if Enabled(service.Managed) && policy.NeedsIsolationFirewall(service) {
				return true, nil
			}
		case "host":
			for _, listener := range service.Listeners {
				if Enabled(listener.Firewall) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func BridgeName(id string) string {
	return shortName("nv2", id)
}

func (listener Listener) Port() (string, error) {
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

func UniquePortPairs(ports [][2]string) [][2]string {
	if len(ports) < 2 {
		return ports
	}
	result := slices.Clone(ports)
	slices.SortFunc(result, func(a, b [2]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
	})
	return slices.Compact(result)
}

func ReadNetwork(input io.Reader) (Network, error) {
	var state Network
	const maxBytes = 64 << 20
	raw, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil || len(raw) > maxBytes || json.Unmarshal(raw, &state) != nil || state.Services == nil {
		return Network{}, errors.New("compiled effective state is missing or has invalid services")
	}
	return state, nil
}

func (effective Network) ServiceIDs() (keys []string) {
	for key := range effective.Services {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (service NetworkService) ListenerIDs() (keys []string) {
	for key := range service.Listeners {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (service NetworkService) RouteIDs() (keys []string) {
	for key := range service.Routes {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

type VLANPolicy struct {
	VLANID     *int   `json:"vlanId"`
	VLANParent string `json:"vlanParent"`
}

func VLANKey(parent string, id int) string {
	hash := sha256.Sum256([]byte(parent + "\x00" + strconv.Itoa(id)))
	return hex.EncodeToString(hash[:5])
}

func VRF(policy NetworkPolicy) (string, error) {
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
	return "nv2vrf" + VLANKey(policy.VLANParent, *policy.VLANID)[:7], nil
}
