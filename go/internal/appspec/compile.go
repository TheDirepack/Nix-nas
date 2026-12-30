package appspec

import (
	"maps"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func (s *Schema) Compile(document map[string]any, capabilities map[string]bool) (map[string]any, error) {
	return s.compile(document, capabilities, Platform{})
}

func (s *Schema) compile(document map[string]any, capabilities map[string]bool, platform Platform) (map[string]any, error) {
	document, err := RetireBackupRemote(document)
	if err != nil {
		return nil, err
	}
	effective, err := s.Normalize(document)
	if err != nil {
		return nil, err
	}
	if err := validateSemantics(effective, capabilities, platform.StoragePaths); err != nil {
		return nil, err
	}
	derive(effective, platform)
	if platform.StoragePaths != (StoragePaths{}) {
		effective["derived"].(object)["storagePaths"] = platform.StoragePaths
	}
	return effective, nil
}

// Tolerate reports whether an enabled application that this appliance cannot
// run is left out instead of refusing the whole document.
type Tolerate func(id string, reason error) bool

// CompileAvailable compiles like Compile, but lets the caller leave out an
// application whose capability or network is absent.
func (s *Schema) CompileAvailable(document map[string]any, platform Platform, tolerate Tolerate) (map[string]any, error) {
	effective, err := s.compile(document, nil, platform)
	if err != nil {
		return nil, err
	}
	services := effective["services"].(object)
	for _, id := range slices.Sorted(maps.Keys(services)) {
		service, location := services[id].(object), "$.services."+id
		err := requireCapabilities(location, service, platform.Capabilities)
		if err == nil {
			err = requireNetworks(location, service, platform)
		}
		if err == nil {
			err = requirePorts(location, service, effective["networkProfiles"].(object), platform)
		}
		if signIn := effective["derived"].(object)["signIns"].(map[string]appmodel.SignIn)[id]; err == nil && signIn.Isolated && signIn.SSO == "oidc" && !appmodel.NamedHost(signIn.Host) {
			err = policyError("sign-in-network", location+".identity", "a container with a network of its own reaches Authentik only by name: set nas.identity.publicHost to a name instead of an address")
		}
		if err != nil && !tolerate(id, err) {
			return nil, err
		}
	}
	if len(platform.Networks) != 0 {
		effective["derived"].(object)["networks"] = platform.Networks
	}
	return effective, nil
}

func derive(effective object, platform Platform) {
	services, profiles := effective["services"].(object), effective["networkProfiles"].(object)
	authorization := make(object, len(services))
	runtimes := make(object, len(services))
	readiness := make(object)
	routes := make([]any, 0)
	for _, serviceID := range slices.Sorted(maps.Keys(services)) {
		service := services[serviceID].(object)
		capabilities := object{"access": "application." + serviceID + ".access"}
		for _, item := range items(service["authorization"].(object), "capabilities") {
			id := item.(object)["id"].(string)
			capabilities[id] = "application." + serviceID + "." + id
		}
		authorization[serviceID] = object{"capabilities": capabilities}

		runtime := service["runtime"].(object)
		owner := "nas-v2-" + serviceID + ".service"
		switch runtime["type"] {
		case "systemd":
			owner = runtime["unit"].(string)
		case "compose":
			owner = "nas-v2-" + serviceID + ".target"
		}
		if service["workload"].(object)["kind"] == "session" {
			owner = "nas-v2-session-" + serviceID + ".target"
		}
		runtimes[serviceID] = object{"type": runtime["type"], "ownerUnit": owner, "managed": service["managed"]}
		workload := service["workload"].(object)
		onDemand := workload["kind"] == "daemon" && workload["activation"] == "on-demand"
		isolated := servicePolicy(service, profiles)["mode"] == "isolated"
		published := make(map[int]string)
		exposures := service["routes"].(object)
		for _, routeID := range slices.Sorted(maps.Keys(exposures)) {
			route := exposures[routeID].(object)
			auth := route["auth"].(object)
			target := cloneValue(route["target"]).(object)
			if isolated && target["type"] != "unix-http" {
				container, _ := route["runtimeTarget"].(string)
				port := portNumber(target["port"])
				target["host"], target["port"] = Publication(serviceID, container, port), PublicationPort
				published[port] = target["host"].(string)
			}
			var capability any
			if auth["mode"] == "identity" {
				capability = capabilities[auth["capability"].(string)]
			}
			routes = append(routes, object{
				"service": serviceID, "route": routeID, "authMode": auth["mode"],
				"requiredCapability": capability, "onDemandWake": onDemand,
				"target": target, "exposure": cloneValue(route["exposure"]),
				"networks": cloneValue(route["networks"]), "proxy": cloneValue(route["proxy"]), "portal": cloneValue(route["portal"]),
			})
		}
		if probes := publishedReadiness(service, published); probes != nil {
			readiness[serviceID] = probes
		}
	}

	backup := make([]any, 0)
	storage := effective["storageResources"].(object)
	for _, id := range slices.Sorted(maps.Keys(storage)) {
		resource := storage[id].(object)
		if resource["stateClass"] == "authoritative" && resource["backup"].(object)["enabled"] == true {
			backup = append(backup, id)
		}
	}
	effective["derived"] = object{
		"authorization": authorization, "runtime": runtimes, "routes": routes, "backupResources": backup,
		"readiness": readiness, "signIns": deriveSignIns(effective, profiles, platform),
	}
}

func Plan(effective map[string]any) map[string]any {
	runtimes := make([]any, 0)
	systemd := make([]any, 0)
	authentik := make([]any, 0)
	caddy := make([]any, 0)
	networking := make([]any, 0)
	storage := make([]any, 0)

	services := effective["services"].(object)
	profiles := effective["networkProfiles"].(object)
	derived := effective["derived"].(object)
	serviceIDs := slices.Sorted(maps.Keys(services))
	for _, id := range serviceIDs {
		service := services[id].(object)
		workload := service["workload"].(object)
		owner := derived["runtime"].(object)[id].(object)["ownerUnit"]
		runtimes = append(runtimes, object{
			"action": "ensure-runtime", "service": id, "runtimeType": service["runtime"].(object)["type"],
			"ownerUnit": owner, "enabled": service["enabled"], "managed": service["managed"],
			"workloadKind": workload["kind"], "activation": workload["activation"],
		})
		for _, value := range items(service, "dependencies") {
			dependency := value.(object)
			systemd = append(systemd, object{
				"action": "dependency", "service": id, "dependsOn": dependency["service"], "condition": dependency["condition"],
			})
		}
		switch workload["kind"] {
		case "job":
			for index, schedule := range items(workload, "schedules") {
				systemd = append(systemd, object{
					"action": "timer", "service": id, "scheduleIndex": index, "schedule": cloneValue(schedule),
				})
			}
		case "daemon":
			if workload["activation"] == "on-demand" {
				names := append([]string{}, slices.Sorted(maps.Keys(service["routes"].(object)))...)
				systemd = append(systemd, object{
					"action": "socket-activation", "service": id, "routes": names, "idleSeconds": workload["idleSeconds"],
				})
			}
		}
		capabilities := derived["authorization"].(object)[id].(object)["capabilities"].(object)
		for _, capability := range slices.Sorted(maps.Keys(capabilities)) {
			authentik = append(authentik, object{
				"action": "ensure-capability", "service": id, "capability": capability, "canonicalName": capabilities[capability],
			})
		}
		if policy := servicePolicy(service, profiles); policy != nil {
			networking = append(networking, object{"action": "service-policy", "service": id, "policy": cloneValue(policy)})
		}
		listeners := service["listeners"].(object)
		for _, name := range slices.Sorted(maps.Keys(listeners)) {
			listener := listeners[name].(object)
			networking = append(networking, object{
				"action": "listener", "service": id, "listener": name, "protocol": listener["protocol"],
				"exposure": cloneValue(listener["exposure"]), "firewall": listener["firewall"], "networks": cloneValue(listener["networks"]),
			})
		}
	}
	for _, id := range serviceIDs {
		service := services[id].(object)
		interfaces := service["interfaces"].(object)
		for _, name := range slices.Sorted(maps.Keys(interfaces)) {
			networking = append(networking, object{"action": "interface", "service": id, "name": name, "interface": cloneValue(interfaces[name])})
		}
		for _, connection := range items(service, "connections") {
			networking = append(networking, object{"action": "connection", "service": id, "connection": cloneValue(connection)})
		}
	}
	for _, route := range items(derived, "routes") {
		action := cloneValue(route).(object)
		action["action"] = "route"
		caddy = append(caddy, action)
	}
	resources := effective["storageResources"].(object)
	for _, id := range slices.Sorted(maps.Keys(resources)) {
		resource := resources[id].(object)
		storage = append(storage, object{
			"action": "resource", "resource": id, "path": resource["path"], "stateClass": resource["stateClass"],
			"backup": cloneValue(resource["backup"]), "fileBrowser": cloneValue(resource["fileBrowser"]),
		})
	}
	for _, id := range serviceIDs {
		for _, attachment := range items(services[id].(object), "storage") {
			storage = append(storage, object{
				"action": "attach", "service": id, "attachment": cloneValue(attachment),
			})
		}
	}
	return object{
		"schemaVersion": 1, "generation": effective["generation"], "runtime": runtimes, "systemd": systemd,
		"authentik": authentik, "caddy": caddy, "network": networking, "storageBackup": storage,
		"review": Review(effective),
	}
}
