package v2spec

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const (
	appRoot        = "/var/lib/nas-control/apps"
	credentialRoot = "/run/nas-secrets" // #nosec G101 -- runtime directory, no credential material
)

func policyError(code, location, message string) error {
	return documentError(code, location, errors.New(message))
}

func absolutePath(value, location string) (string, error) {
	if strings.IndexFunc(value, func(character rune) bool {
		return character < 0x20 || character == 0x7f
	}) >= 0 {
		return "", policyError("unsafe-path", location, "path contains a forbidden control character")
	}
	clean, err := syspath.NewAbs(value)
	if err != nil {
		return "", documentError("unsafe-path", location, err)
	}
	return clean.String(), nil
}

func beneath(root, path string) bool {
	return root == path || strings.HasPrefix(path, strings.TrimSuffix(root, "/")+"/")
}

// ResolveExisting resolves existing ancestors, leaving a missing suffix lexical.
func ResolveExisting(path string) (string, error) {
	prefix := path
	for {
		_, err := os.Lstat(prefix)
		if err == nil {
			resolved, err := filepath.EvalSymlinks(prefix)
			if err != nil {
				return "", err
			}
			return filepath.Join(resolved, strings.TrimPrefix(path, prefix)), nil
		}
		if !errors.Is(err, os.ErrNotExist) || prefix == "/" {
			return "", err
		}
		prefix = filepath.Dir(prefix)
	}
}

func checkHostPath(root, value, location string) error {
	path, err := absolutePath(value, location)
	if err != nil {
		return err
	}
	if !beneath(root, path) {
		return documentError("path-containment", location, fmt.Errorf("path must be beneath %s", root))
	}
	resolvedRoot, err := ResolveExisting(root)
	if err != nil {
		return documentError("symlink-escape", location, err)
	}
	resolvedPath, err := ResolveExisting(path)
	if err != nil {
		return documentError("symlink-escape", location, err)
	}
	if !beneath(resolvedRoot, resolvedPath) {
		return documentError("symlink-escape", location, fmt.Errorf("path resolves outside %s", root))
	}
	return nil
}

func validateResources(resources, credentials object) error {
	for _, id := range slices.Sorted(maps.Keys(resources)) {
		resource := resources[id].(object)
		location := "$.storageResources." + id
		if _, err := absolutePath(resource["path"].(string), location+".path"); err != nil {
			return err
		}
		template, defined := resource["pathTemplate"].(string)
		if defined {
			if _, err := absolutePath(template, location+".pathTemplate"); err != nil {
				return err
			}
		}
		scope := resource["scope"].(string)
		if (scope == "user" || scope == "instance") && !strings.Contains(template, "{"+scope+"}") {
			return policyError("storage-template", location+".pathTemplate", "scoped storage requires a matching template variable")
		}
		backup := resource["backup"].(object)
		if (resource["stateClass"] == "cache" || resource["stateClass"] == "ephemeral") && backup["enabled"] == true {
			return policyError("backup-state-class", location+".backup.enabled", "cache or ephemeral storage cannot be backed up")
		}
		if backup["consistency"] == "zfs-snapshot" && resource["dataset"] == nil {
			return policyError("backup-consistency", location+".dataset", "zfs-snapshot consistency requires a dataset")
		}
	}
	for _, id := range slices.Sorted(maps.Keys(credentials)) {
		path := credentials[id].(object)["path"].(string)
		location := "$.credentials." + id + ".path"
		if err := checkHostPath(credentialRoot, path, location); err != nil {
			var detail *DocumentError
			if errors.As(err, &detail) && detail.Code == "path-containment" {
				return documentError("credential-path", location, detail.Err)
			}
			return err
		}
	}
	return nil
}

func validateRuntime(id string, runtime object) error {
	location := "$.services." + id + ".runtime"
	root := filepath.Join(appRoot, id)
	switch runtime["type"] {
	case "vm", "quadlet", "compose":
		return checkHostPath(root, runtime["source"].(string), location+".source")
	case "python":
		if file, ok := runtime["dependencies"].(object)["requirementsFile"].(string); ok {
			if err := checkHostPath(root, file, location+".dependencies.requirementsFile"); err != nil {
				return err
			}
		}
		if file, ok := runtime["entrypoint"].(object)["script"].(string); ok {
			return checkHostPath(root, file, location+".entrypoint.script")
		}
	case "exec":
		executable, err := absolutePath(items(runtime, "command")[0].(string), location+".command[0]")
		if err != nil {
			return err
		}
		if executable == "/" {
			return policyError("runtime-command", location+".command[0]", "executable path must name a file")
		}
	case "systemd":
		unit := runtime["unit"].(string)
		suffix := filepath.Ext(unit)
		if _, err := syspath.NewUnit(unit); err != nil ||
			!slices.Contains([]string{".service", ".timer", ".target", ".path", ".socket", ".mount"}, suffix) {
			return policyError("runtime-unit", location+".unit", "invalid systemd runtime unit")
		}
	}
	return nil
}

func validateWorkload(location string, workload object, kind string) error {
	switch workload["kind"] {
	case "daemon":
		if workload["activation"] == "on-demand" && workload["idleSeconds"] == nil {
			return policyError("workload-lifecycle", location+".idleSeconds", "on-demand daemons require idleSeconds")
		}
		if len(items(workload, "schedules")) != 0 {
			return policyError("workload-lifecycle", location+".schedules", "daemons cannot declare schedules")
		}
	case "job":
		if workload["activation"] != nil || workload["idleSeconds"] != nil {
			return policyError("workload-lifecycle", location, "jobs cannot declare daemon activation or idle fields")
		}
	case "session":
		if workload["activation"] != nil || workload["idleSeconds"] != nil || workload["schedules"] != nil {
			return policyError("workload-lifecycle", location, "sessions cannot declare daemon or job lifecycle fields")
		}
		if kind != "oci" {
			return policyError("runtime-session", strings.TrimSuffix(location, ".workload")+".runtime.type", "sessions require direct OCI runtime")
		}
	}
	return nil
}

func servicePolicy(service, profiles object) object {
	if id, ok := service["networkProfile"].(string); ok {
		policy, _ := profiles[id].(object)
		return policy
	}
	policy, _ := service["network"].(object)
	return policy
}

func validateServicePolicy(location string, service, profiles object) error {
	if profile, ok := service["networkProfile"].(string); ok {
		if service["network"] != nil {
			return policyError("network-policy", location, "use either network or networkProfile")
		}
		if profiles[profile] == nil {
			return policyError("missing-reference", location+".networkProfile", "unknown network profile")
		}
	}
	policy := servicePolicy(service, profiles)
	hostPorts, _ := policy["allowedHostPorts"].([]any)
	for i, value := range hostPorts {
		port := portNumber(value)
		if firewallrule.ClaimsSensitive(port, port, "tcp") || firewallrule.ClaimsSensitive(port, port, "udp") {
			return policyError("network-policy", fmt.Sprintf("%s.network.allowedHostPorts[%d]", location, i), "an isolated workload cannot reach ssh or mDNS on the host")
		}
	}
	runtime := service["runtime"].(object)["type"].(string)
	managedBridge := service["managed"] == true && (isContainer(runtime) || runtime == "compose")
	if policy["vlanId"] != nil {
		if policy["mode"] != "isolated" {
			return policyError("network-vlan", location+".network.vlanId", "VLAN selection requires isolated networking")
		}
		if !managedBridge {
			return policyError("network-vlan-runtime", location+".network.vlanId", "VLAN selection requires a managed OCI, Quadlet, or Compose runtime")
		}
	}
	if policy["mode"] == "isolated" {
		if service["workload"].(object)["kind"] == "session" {
			if len(service["routes"].(object)) != 0 || len(service["listeners"].(object)) != 0 {
				return policyError("network-session-endpoints", location, "sessions cannot expose fixed routes or listeners")
			}
		} else if !managedBridge {
			return policyError("network-isolated-runtime", location+".network.mode", "isolated networking requires a managed bridged runtime")
		}
	}
	return nil
}

func validateAttachments(location string, service, resources, credentials object) error {
	runtime := service["runtime"].(object)["type"]
	mounts := make(map[string]bool)
	for i, value := range items(service, "storage") {
		attachment := value.(object)
		path := fmt.Sprintf("%s.storage[%d]", location, i)
		if resources[attachment["resource"].(string)] == nil {
			return policyError("missing-reference", path+".resource", "unknown storage resource")
		}
		mount, err := absolutePath(attachment["mountPath"].(string), path+".mountPath")
		if err != nil {
			return err
		}
		if mounts[mount] {
			return policyError("storage-conflict", path+".mountPath", "conflicting storage mount target")
		}
		mounts[mount] = true
		if runtime == "compose" && attachment["target"] == nil {
			return policyError("compose-target", path+".target", "Compose storage requires a target service")
		}
		if runtime == "vm" && attachment["mountTag"] == nil {
			return policyError("vm-storage", path+".mountTag", "VM storage requires a virtiofs mountTag")
		}
	}
	for i, value := range items(service, "credentials") {
		attachment := value.(object)
		path := fmt.Sprintf("%s.credentials[%d]", location, i)
		if credentials[attachment["credential"].(string)] == nil {
			return policyError("missing-reference", path+".credential", "unknown credential")
		}
		if attachment["use"] == "file" {
			mount, ok := attachment["mountPath"].(string)
			if !ok {
				return policyError("credential-attachment", path+".mountPath", "file credentials require a mountPath")
			}
			if _, err := absolutePath(mount, path+".mountPath"); err != nil {
				return err
			}
		}
		if runtime == "compose" && attachment["target"] == nil {
			return policyError("compose-target", path+".target", "Compose credentials require a target service")
		}
	}
	for i, value := range items(service["resources"].(object), "accelerators") {
		accelerator := value.(object)
		path := fmt.Sprintf("%s.resources.accelerators[%d]", location, i)
		switch {
		case runtime == "vm":
			device, _ := accelerator["device"].(string)
			if accelerator["mode"] != "passthrough" || !strings.HasPrefix(device, "pci:") {
				return policyError("gpu-passthrough", path, "VM GPUs require passthrough and an explicit PCI selector")
			}
		case runtime == "compose" && accelerator["target"] == nil:
			return policyError("compose-target", path+".target", "Compose accelerators require a target service")
		case accelerator["mode"] == "passthrough":
			return policyError("gpu-mode", path+".mode", "GPU passthrough requires a VM runtime")
		}
	}
	if len(items(service, "files")) != 0 {
		return policyError("managed-file-unavailable", location+".files", "managed file delivery is unavailable")
	}
	return nil
}

func validateSemantics(document object, platform map[string]bool) error {
	resources, credentials := document["storageResources"].(object), document["credentials"].(object)
	if err := validateResources(resources, credentials); err != nil {
		return err
	}
	profiles, services := document["networkProfiles"].(object), document["services"].(object)
	for _, id := range slices.Sorted(maps.Keys(profiles)) {
		profile := profiles[id].(object)
		if profile["vlanId"] != nil && profile["mode"] != "isolated" {
			return policyError("network-vlan", "$.networkProfiles."+id+".vlanId", "VLAN selection requires isolated networking")
		}
	}
	serviceIDs := slices.Sorted(maps.Keys(services))
	for _, id := range serviceIDs {
		service := services[id].(object)
		location := "$.services." + id
		runtime := service["runtime"].(object)
		if err := validateRuntime(id, runtime); err != nil {
			return err
		}
		if err := validateWorkload(location+".workload", service["workload"].(object), runtime["type"].(string)); err != nil {
			return err
		}
		if platform != nil {
			for _, value := range items(service, "requiresCapabilities") {
				if capability := value.(string); !platform[capability] {
					return documentError("platform-capability", location+".requiresCapabilities", fmt.Errorf("unavailable platform capability %q", capability))
				}
			}
		}
		if err := validateServicePolicy(location, service, profiles); err != nil {
			return err
		}
		if err := validateAttachments(location, service, resources, credentials); err != nil {
			return err
		}
	}
	if err := validateRoutesAndListeners(services, profiles, serviceIDs); err != nil {
		return err
	}
	return validateDependencies(services, serviceIDs)
}
