package appspec

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

// HostIDs returns the first host user and group ID of the containers of an
// application. It follows from the name alone, like Publication.
func HostIDs(service string) int {
	digest := sha256.Sum256([]byte(service))
	return workloadrule.HostIDs(int(binary.BigEndian.Uint32(digest[:])))
}

func ownsUsers(service object) bool {
	return service["sandbox"].(object)["userNamespace"] == "private"
}

// validateHostIDs includes the disabled applications: their named volumes keep
// files under the IDs of their range.
func validateHostIDs(services object, ids []string) error {
	var taken []int
	var owners []string
	for _, id := range ids {
		if !ownsUsers(services[id].(object)) {
			continue
		}
		first := HostIDs(id)
		if i := workloadrule.SharedIDs(taken, first); i >= 0 {
			return documentError("user-namespace-conflict", "$.services."+id, fmt.Errorf("the application gets the same range of host users as %s; rename one of them", owners[i]))
		}
		taken, owners = append(taken, first), append(owners, id)
	}
	return nil
}

func validateSandbox(location string, sandbox object, runtime, network string) error {
	container := workloadrule.ManagedBridge(true, runtime)
	if sandbox["userNamespace"] != nil && !container {
		return policyError("user-namespace", location+".userNamespace", "only a container can have users of its own; remove userNamespace")
	}
	isolated, own := network == "isolated", sandbox["userNamespace"] == "private"
	for i, value := range items(sandbox, "addCapabilities") {
		class := value.(string)
		path := fmt.Sprintf("%s.addCapabilities[%d]", location, i)
		if sandbox["mode"] != "strict" && !container {
			return policyError("capability-grant", path, "capabilities need the sandbox mode strict; the mode inherit keeps what the unit sets")
		}
		if _, ok := workloadrule.Grants(class, runtime != "systemd", isolated, false); !ok {
			return policyError("capability-grant", path, class+" is not available to this application: it would reach beyond its container or its network")
		}
		if _, ok := workloadrule.Grants(class, true, isolated, own); own && !ok {
			return policyError("capability-grant", path, class+" has no effect for an application with users of its own here; sandbox.userNamespace: host gives it effect, and makes root in the container the root user of the NAS")
		}
	}
	return nil
}
