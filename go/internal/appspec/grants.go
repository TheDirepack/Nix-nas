package appspec

import (
	"fmt"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

func validateGrants(services, profiles object, ids []string) error {
	for _, id := range ids {
		service := services[id].(object)
		location := "$.services." + id
		if service["creator"] == id {
			return policyError("grant-self", location+".creator", "an application cannot be its own creator")
		}
		grants, present := service["grants"].(object)
		if !present {
			continue
		}
		location += ".grants"
		runtime := service["runtime"].(object)["type"].(string)
		policy := servicePolicy(service, profiles)
		if policy["mode"] != "isolated" || !ownBridge(service, policy, runtime) {
			return policyError("grant-network", location, "grants need a container with a network of its own (network.mode: isolated) and without a VLAN; a session cannot have them")
		}
		if !workloadrule.ComposeTarget(runtime, grants["runtimeTarget"] != nil) {
			return policyError("compose-target", location+".runtimeTarget", "grants of a Compose application name the container that uses them")
		}
		for _, kind := range [][2]string{{"create", "template"}, {"use", "service"}} {
			list, field, seen := kind[0], kind[1], map[string]bool{}
			for i, value := range items(grants, list) {
				path := fmt.Sprintf("%s.%s[%d]", location, list, i)
				other := value.(object)[field].(string)
				target, known := services[other].(object)
				switch {
				case !known:
					return policyError("missing-reference", path+"."+field, fmt.Sprintf("the application %q does not exist: it was removed or renamed", other))
				case other == id:
					return policyError("grant-self", path, "a grant names another application")
				case seen[other]:
					return policyError("grant-duplicate", path, fmt.Sprintf("the grants name %q twice", other))
				case list == "create" && target["runtime"].(object)["type"] != "oci":
					return policyError("grant-template", path, "only an application with the runtime oci can be a template")
				}
				seen[other] = true
			}
		}
	}
	return nil
}

func reviewGrants(service object, add addFact) {
	if creator, present := service["creator"].(string); present {
		add("creator", "The application %s may change, stop and start it, and reaches its interfaces.", creator)
	}
	grants, _ := service["grants"].(object)
	for _, value := range items(grants, "create") {
		grant := value.(object)
		add("create", "It can create and manage up to %v applications from the template %s.", grant["maxInstances"], grant["template"])
	}
	for _, value := range items(grants, "use") {
		grant := value.(object)
		add("use", "It may %s the application %s.", strings.Join(stringItems(grant, "actions"), " and "), grant["service"])
	}
}
