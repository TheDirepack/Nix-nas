package appspec

import (
	"fmt"

	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

func validateDependencies(services object, ids []string) error {
	pending := make(map[string]int)
	position := make(map[string]int, len(ids))
	for i, id := range ids {
		position[id] = i
	}
	var edges []workloadrule.Edge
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
		var earlier []string
		for i, value := range dependencies {
			dependency := value.(object)
			targetID := dependency["service"].(string)
			path := fmt.Sprintf("$.services.%s.dependencies[%d]", id, i)
			target, found := services[targetID].(object)
			var kind string
			if found {
				kind, _ = target["workload"].(object)["kind"].(string)
			}
			condition, _ := dependency["condition"].(string)
			switch workloadrule.Dependency(
				id, targetID, earlier, found, service["enabled"] == true, target["enabled"] == true,
				condition, kind, target["readiness"] != nil,
			) {
			case workloadrule.DependencyOK: // the edge is accepted
			case workloadrule.DependencySelf:
				return policyError("dependency-self", path, "a service cannot depend on itself")
			case workloadrule.DependencyDuplicate:
				return policyError("dependency-duplicate", path, "duplicate dependency")
			case workloadrule.DependencyUnknown:
				return policyError("missing-reference", path+".service", fmt.Sprintf("unknown dependency %q", targetID))
			case workloadrule.DependencyDisabled:
				return policyError("dependency-disabled", path+".service", "an enabled service depends on a disabled service")
			case workloadrule.DependencyCondition:
				switch condition {
				case "completed":
					return policyError("dependency-condition", path+".condition", "completed requires a job target")
				case "ready":
					return policyError("dependency-condition", path+".condition", "ready requires a non-job target with readiness probes")
				}
				return policyError("dependency-condition", path+".condition", "condition must be started, ready or completed")
			}
			earlier = append(earlier, targetID)
			dependents[targetID] = append(dependents[targetID], id)
			edges = append(edges, workloadrule.Edge{Service: position[id], Target: position[targetID]})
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
	rank := make([]int, len(ids))
	for i := range rank {
		rank[i] = -1
	}
	for i, id := range roots {
		rank[position[id]] = i
	}
	if bad := workloadrule.Ordered(rank, edges); bad >= 0 {
		return policyError("dependency-cycle", "$.services."+ids[edges[bad].Service]+".dependencies", "service dependency cycle")
	}
	return nil
}
