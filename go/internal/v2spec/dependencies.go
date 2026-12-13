package v2spec

import "fmt"

func validateDependencies(services object, ids []string) error {
	pending := make(map[string]int)
	dependents := make(map[string][]string)
	var roots []string
	for _, id := range ids {
		service := services[id].(object)
		dependencies := items(service, "dependencies")
		if len(dependencies) == 0 {
			roots = append(roots, id)
			continue
		}
		pending[id] = len(dependencies)
		seen := make(map[string]bool)
		for i, value := range dependencies {
			dependency := value.(object)
			targetID := dependency["service"].(string)
			path := fmt.Sprintf("$.services.%s.dependencies[%d]", id, i)
			if targetID == id {
				return policyError("dependency-self", path, "a service cannot depend on itself")
			}
			if seen[targetID] {
				return policyError("dependency-duplicate", path, "duplicate dependency")
			}
			seen[targetID] = true
			target, found := services[targetID].(object)
			if !found {
				return policyError("missing-reference", path+".service", fmt.Sprintf("unknown dependency %q", targetID))
			}
			if service["enabled"] == true && target["enabled"] != true {
				return policyError("dependency-disabled", path+".service", "an enabled service depends on a disabled service")
			}
			kind := target["workload"].(object)["kind"]
			switch dependency["condition"] {
			case "completed":
				if kind != "job" {
					return policyError("dependency-condition", path+".condition", "completed requires a job target")
				}
			case "ready":
				if kind == "job" || target["readiness"] == nil {
					return policyError("dependency-condition", path+".condition", "ready requires a non-job target with readiness probes")
				}
			}
			dependents[targetID] = append(dependents[targetID], id)
		}
	}
	for i := 0; i < len(roots); i++ {
		for _, id := range dependents[roots[i]] {
			pending[id]--
			if pending[id] == 0 {
				roots = append(roots, id)
			}
		}
	}
	for _, id := range ids {
		if pending[id] != 0 {
			return policyError("dependency-cycle", "$.services."+id+".dependencies", "service dependency cycle")
		}
	}
	return nil
}
