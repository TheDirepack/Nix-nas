package appmodel

import (
	"crypto/sha256"
	"fmt"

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

// Flows returns what the firewall opens between the applications.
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
	}
	return workloadrule.Flows(declared), nil
}
