package appspec

import (
	"fmt"
	"maps"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

// maxLabel is the longest label of a DNS name.
const maxLabel = 63

// ownBridge reports whether an isolated service can join a second network of V2.
func ownBridge(service, policy object, runtime string) bool {
	return policy["vlanId"] == nil && service["workload"].(object)["kind"] != "session" &&
		workloadrule.ManagedBridge(service["managed"] == true, runtime)
}

func validateConnections(services, profiles object, ids []string) error {
	for _, id := range ids {
		service := services[id].(object)
		interfaces, connections := service["interfaces"].(object), items(service, "connections")
		if len(interfaces)+len(connections) == 0 {
			continue
		}
		location := "$.services." + id
		runtime := service["runtime"].(object)["type"].(string)
		policy := servicePolicy(service, profiles)
		if policy["mode"] != "isolated" || !ownBridge(service, policy, runtime) {
			return policyError("connection-network", location, "interfaces and connections need a container with a network of its own (network.mode: isolated) and without a VLAN; a session cannot have them")
		}
		for _, name := range slices.Sorted(maps.Keys(interfaces)) {
			path := location + ".interfaces." + name
			if len(name) > maxLabel || len(id) > maxLabel {
				return policyError("interface-name", path, fmt.Sprintf("the names of an interface and of its application have at most %d characters", maxLabel))
			}
			if !workloadrule.ComposeTarget(runtime, interfaces[name].(object)["runtimeTarget"] != nil) {
				return policyError("compose-target", path+".runtimeTarget", "a Compose interface names the container that offers it")
			}
		}
		var earlier []string
		for i, value := range connections {
			connection := value.(object)
			path := fmt.Sprintf("%s.connections[%d]", location, i)
			container, hasContainer := connection["runtimeTarget"].(string)
			if !workloadrule.ComposeTarget(runtime, hasContainer) {
				return policyError("compose-target", path+".runtimeTarget", "a Compose connection names the container that uses it")
			}
			targetID, name := connection["service"].(string), connection["interface"].(string)
			target, known := services[targetID].(object)
			declared := false
			if known {
				_, declared = target["interfaces"].(object)[name]
			}
			key := targetID + "/" + name + "/" + container
			switch workloadrule.Connect(id, targetID, key, earlier, known, declared, service["enabled"] == true, target["enabled"] == true) {
			case workloadrule.ConnectOK: // the connection is accepted
			case workloadrule.ConnectSelf:
				return policyError("connection-self", path, "an application reaches its own containers without a connection")
			case workloadrule.ConnectDuplicate:
				return policyError("connection-duplicate", path, "duplicate connection")
			case workloadrule.ConnectUnknown:
				return policyError("missing-reference", path+".service", fmt.Sprintf("the application %q does not exist: it was removed or renamed", targetID))
			case workloadrule.ConnectInterface:
				return policyError("missing-reference", path+".interface", fmt.Sprintf("the application %q offers no interface %q", targetID, name))
			case workloadrule.ConnectDisabled:
				return policyError("connection-disabled", path+".service", fmt.Sprintf("the application %q is off; turn it on, or remove the connection", targetID))
			}
			earlier = append(earlier, key)
		}
	}
	return nil
}
