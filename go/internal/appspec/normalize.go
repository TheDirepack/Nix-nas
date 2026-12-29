package appspec

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

type object = map[string]any

// Normalize validates and clones the declared document before applying V2 defaults.
func (s *Schema) Normalize(document map[string]any) (map[string]any, error) {
	if err := s.Validate(document); err != nil {
		return nil, err
	}
	result := cloneValue(document).(object)
	setDefaults(result, object{"generation": 1})
	for _, value := range child(result, "storageResources") {
		resource := value.(object)
		setDefaults(resource, object{"scope": "system", "capabilities": []any{"read"}})
		setDefaults(child(resource, "backup"), object{"enabled": false, "consistency": "filesystem"})
		// Documents and backups from before the storage backends have this name.
		if backup := child(resource, "backup"); backup["consistency"] == "zfs-snapshot" {
			backup["consistency"] = "snapshot"
		}
		setDefaults(child(resource, "fileBrowser"), object{"visible": false})
	}
	for _, credential := range child(result, "credentials") {
		setDefaults(credential.(object), object{"required": true})
	}
	services := result["services"].(object)
	profiles := child(result, "networkProfiles")
	if err := normalizeProfiles(profiles, services); err != nil {
		return nil, err
	}
	for id, service := range services {
		normalizeService(id, service.(object))
	}
	if err := s.Validate(result); err != nil {
		return nil, err
	}
	return result, nil
}

func cloneValue(value any) any {
	switch value := value.(type) {
	case object:
		result := make(object, len(value))
		for key, item := range value {
			result[key] = cloneValue(item)
		}
		return result
	case []any:
		result := make([]any, len(value))
		for i, item := range value {
			result[i] = cloneValue(item)
		}
		return result
	default:
		return value
	}
}

func setDefaults(target, defaults object) {
	for key, value := range defaults {
		if _, present := target[key]; !present {
			target[key] = value
		}
	}
}

func child(parent object, key string) object {
	value, present := parent[key]
	if !present {
		value = object{}
		parent[key] = value
	}
	return value.(object)
}

func items(parent object, key string) []any {
	values, _ := parent[key].([]any)
	return values
}

// defaultPythonImage follows the latest stable Python 3 release.
const defaultPythonImage = "docker.io/library/python:3-slim"

func normalizeProfiles(profiles, services object) error {
	type profileUse struct{ container, native bool }
	uses := make(map[string]profileUse)
	for _, value := range services {
		service := value.(object)
		id, ok := service["networkProfile"].(string)
		if !ok {
			continue
		}
		use := uses[id]
		if workloadrule.ManagedBridge(true, service["runtime"].(object)["type"].(string)) {
			use.container = true
		} else {
			use.native = true
		}
		uses[id] = use
	}
	for _, id := range slices.Sorted(maps.Keys(profiles)) {
		policy := profiles[id].(object)
		if _, explicit := policy["mode"]; !explicit && uses[id].container {
			if uses[id].native {
				return documentError(
					"ambiguous-network-mode", "$.networkProfiles."+id+".mode",
					fmt.Errorf("network profile %q is shared by container and native services", id),
				)
			}
			policy["mode"] = "isolated"
		}
		normalizeNetwork(policy)
	}
	return nil
}

func normalizeNetwork(policy object) {
	setDefaults(policy, object{
		"mode": "host", "outboundDefault": "allow", "lanAccess": false,
		"allowedHostPorts": []any{}, "allowedEgress": []any{},
	})
	for _, rule := range items(policy, "allowedEgress") {
		setDefaults(rule.(object), object{"ports": []any{}})
	}
}

func normalizeService(id string, service object) {
	setDefaults(service, object{
		"enabled": true, "managed": true, "dependencies": []any{},
		"requiresCapabilities": []any{}, "storage": []any{}, "credentials": []any{}, "connections": []any{},
	})
	setDefaults(child(service, "authorization"), object{"capabilities": []any{}})
	resources := child(service, "resources")
	setDefaults(resources, object{"accelerators": []any{}})
	for _, accelerator := range items(resources, "accelerators") {
		setDefaults(accelerator.(object), object{"vendor": "any", "quantity": 1, "required": false, "mode": "shared"})
	}

	runtime := service["runtime"].(object)
	runtimeKind := runtime["type"].(string)
	normalizeRuntime(id, runtime, runtimeKind)
	sandbox := child(service, "sandbox")
	mode := "inherit"
	switch runtimeKind {
	case "python", "oci":
		mode = "strict"
	}
	setDefaults(sandbox, object{"mode": mode})
	if workloadrule.ManagedBridge(true, runtimeKind) {
		setDefaults(sandbox, object{"userNamespace": "private", "addCapabilities": []any{}, "dropCapabilities": []any{}})
	}
	if sandbox["mode"] == "strict" {
		setDefaults(sandbox, object{
			"readOnlyRoot": true, "writablePaths": []any{}, "tmpfs": []any{},
			"addCapabilities": []any{}, "dropCapabilities": []any{}, "noNewPrivileges": true,
		})
	}

	workload := service["workload"].(object)
	switch workload["kind"] {
	case "daemon":
		setDefaults(workload, object{"activation": "persistent"})
	case "job":
		setDefaults(workload, object{"schedules": []any{}})
		for _, schedule := range items(workload, "schedules") {
			setDefaults(schedule.(object), object{"randomizedDelaySeconds": 0, "persistent": true})
		}
	}

	if value, present := service["readiness"]; present {
		readiness := value.(object)
		setDefaults(readiness, object{"timeoutSeconds": 60, "intervalMilliseconds": 500})
		for _, value := range items(readiness, "probes") {
			probe := value.(object)
			switch probe["type"] {
			case "tcp":
				setDefaults(probe, object{"host": "127.0.0.1"})
			case "http":
				setDefaults(probe, object{"acceptStatusMin": 200, "acceptStatusMax": 399})
			}
		}
	}

	child(service, "interfaces")
	if grants, present := service["grants"].(object); present {
		setDefaults(grants, object{"create": []any{}, "use": []any{}})
		for _, grant := range items(grants, "create") {
			setDefaults(grant.(object), object{"maxInstances": 1})
		}
	}
	normalizeServiceNetwork(service, workloadrule.ManagedBridge(true, runtimeKind), workload["kind"] == "session")
	for _, dependency := range items(service, "dependencies") {
		setDefaults(dependency.(object), object{"condition": "ready"})
	}
	for _, attachment := range items(service, "storage") {
		setDefaults(attachment.(object), object{"access": "read"})
	}
	for _, file := range items(service, "files") {
		setDefaults(file.(object), object{"delivery": "generation", "mode": "0444", "onChange": "restart"})
	}
	for _, route := range child(service, "routes") {
		normalizeRoute(route.(object))
	}
	for _, listener := range child(service, "listeners") {
		setDefaults(listener.(object), object{"firewall": true, "networks": []any{appmodel.LAN}})
	}
}

func normalizeServiceNetwork(service object, container, session bool) {
	_, hasNetwork := service["network"]
	_, usesProfile := service["networkProfile"]
	switch {
	case hasNetwork:
		policy := child(service, "network")
		if container {
			setDefaults(policy, object{"mode": "isolated"})
		}
		normalizeNetwork(policy)
	case session:
		policy := child(service, "network")
		setDefaults(policy, object{"mode": "isolated", "outboundDefault": "deny"})
		normalizeNetwork(policy)
	case container && !usesProfile:
		policy := child(service, "network")
		policy["mode"] = "isolated"
		normalizeNetwork(policy)
	}
}

func normalizeRuntime(id string, runtime object, kind string) {
	switch kind {
	case "python":
		setDefaults(runtime, object{
			"image": defaultPythonImage, "source": filepath.Join(AppRoot, id, "src"), "requireHashes": true,
			"environment": object{}, "uid": workloadrule.Nobody, "gid": workloadrule.Nobody,
		})
		setDefaults(runtime["entrypoint"].(object), object{"args": []any{}})
	case "oci":
		setDefaults(runtime, object{"command": []any{}, "pull": "missing"})
	}
}

func normalizeRoute(route object) {
	setDefaults(route, object{"networks": []any{appmodel.LAN}})
	setDefaults(child(route, "proxy"), object{
		"requestHeaders": object{}, "removeRequestHeaders": []any{}, "responseHeaders": object{},
		"trustedIdentityHeaders": []any{}, "requireHeaders": object{},
	})
	setDefaults(child(route, "portal"), object{"visible": false, "order": 0})
	auth := route["auth"].(object)
	if auth["mode"] == "identity" {
		setDefaults(auth, object{"capability": "access"})
	}
	target := route["target"].(object)
	if target["type"] == "http" || target["type"] == "https" {
		setDefaults(target, object{"host": "127.0.0.1"})
	}
	exposure := route["exposure"].(object)
	if exposure["type"] == "hostname" {
		setDefaults(exposure, object{"path": "/"})
	}
}
