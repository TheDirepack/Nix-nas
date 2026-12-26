package appmodel

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

// Interface is a port that an application offers to other applications.
type Interface struct {
	Protocol, RuntimeTarget string
	Port                    int
}

// Connection asks for one interface of another application.
type Connection struct{ Service, Interface, RuntimeTarget string }

// InterfaceNetwork names the network on which an application offers its
// interfaces. Only its callers join it, and InterfaceBridge is its bridge.
func InterfaceNetwork(id string) string { return "nas-v2-ifc-" + id }

func InterfaceBridge(id string) string { return shortName("nv2i", id) }

// Grants is what an application may do with others.
type Grants struct {
	Create, Use   []struct{}
	RuntimeTarget string
}

// Any reports whether the application gets the socket for its requests.
func (grants Grants) Any() bool { return len(grants.Create)+len(grants.Use) != 0 }

// GrantDirectory holds the socket on which one application sends its requests.
// The socket is the proof of who asks, so only the container of the application
// may get the directory; it finds it at GrantMount.
func GrantDirectory(id string) string { return "/run/nas-application-api/" + id }

// GrantMount is where the container finds the directory.
const GrantMount = "/run/nas"

// GrantSocket is the unit of the socket.
func GrantSocket(id string) string { return "nas-application-api@" + id + ".socket" }

// Creates reports whether the application may create others.
func (service NetworkService) Creates() bool { return len(service.Grants.Create) != 0 }

// CreationNetwork names the network on which an application reaches those that
// it creates. It is on this network before the first one exists, so a creation
// does not restart it.
func CreationNetwork(id string) string { return "nas-v2-own-" + id }

// CreationKey stands for that network where InterfaceBridge and Endpoint take
// an ID. No ID starts with a colon.
func CreationKey(id string) string { return ":own:" + id }

// CreationNetworks lists the creators whose network has a member.
func (effective Network) CreationNetworks(member func(NetworkService) bool) []string {
	var creators []string
	for _, id := range effective.ServiceIDs() {
		service := effective.Services[id]
		if !member(service) {
			continue
		}
		if service.Creates() {
			creators = append(creators, id)
		}
		if service.Creator != "" && len(service.Interfaces) != 0 {
			creators = append(creators, service.Creator)
		}
	}
	slices.Sort(creators)
	return slices.Compact(creators)
}

// InterfaceHost is the name under which callers reach an interface.
func InterfaceHost(id, name string) string { return name + "." + id + ".internal" }

// Endpoint names the host side of a container's link to an interface network.
// The firewall tells the applications apart by it, not by an address that a
// container could forge.
func Endpoint(network, id, container string) string {
	return shortName("nv2p", network+"\x00"+id+"\x00"+container)
}

func shortName(prefix, key string) string {
	return prefix + fmt.Sprintf("%x", sha256.Sum256([]byte(key)))[:11]
}

// Container returns the container that a runtimeTarget selects: only a Compose
// application has more than one.
func (service NetworkService) Container(target string) string {
	if service.Runtime.Type == "compose" {
		return target
	}
	return ""
}

// Flows returns what the firewall opens between the applications: the declared
// connections, and the way from a creator to the interfaces of its creations.
func (effective Network) Flows() ([]workloadrule.Flow, error) {
	var declared []workloadrule.Connection
	for _, id := range effective.ServiceIDs() {
		service := effective.Services[id]
		for _, connection := range service.Connections {
			target := effective.Services[connection.Service]
			offer, found := target.Interfaces[connection.Interface]
			if !found {
				return nil, fmt.Errorf("service %q connects to the interface %q of %q, which does not exist", id, connection.Interface, connection.Service)
			}
			declared = append(declared, workloadrule.Connection{Enabled: Enabled(service.Enabled), Flow: workloadrule.Flow{
				From:     Endpoint(connection.Service, id, service.Container(connection.RuntimeTarget)),
				To:       Endpoint(connection.Service, connection.Service, target.Container(offer.RuntimeTarget)),
				Protocol: offer.Protocol, Port: offer.Port,
			}})
		}
		creator := effective.Services[service.Creator]
		if !creator.Creates() {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(service.Interfaces)) {
			offer, key := service.Interfaces[name], CreationKey(service.Creator)
			declared = append(declared, workloadrule.Connection{Enabled: Enabled(creator.Enabled) && Enabled(service.Enabled), Flow: workloadrule.Flow{
				From:     Endpoint(key, service.Creator, creator.Container(creator.Grants.RuntimeTarget)),
				To:       Endpoint(key, id, service.Container(offer.RuntimeTarget)),
				Protocol: offer.Protocol, Port: offer.Port,
			}})
		}
	}
	return workloadrule.Flows(declared), nil
}
