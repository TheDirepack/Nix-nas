package appspec

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

// Review lists what a person should know before accepting the document: who can
// reach an application without the sign-in of the appliance, and which rights
// it has beyond a container without a network. It refuses nothing.
func Review(effective map[string]any) []map[string]string {
	facts := []map[string]string{}
	services, profiles := effective["services"].(object), effective["networkProfiles"].(object)
	for _, id := range slices.Sorted(maps.Keys(services)) {
		add := func(kind, format string, arguments ...any) {
			facts = append(facts, map[string]string{"service": id, "kind": kind, "text": fmt.Sprintf(format, arguments...)})
		}
		service := services[id].(object)
		reviewExposure(service, add)
		reviewPrivilege(service, servicePolicy(service, profiles), add)
		reviewGrants(service, add)
		if updates, _ := service["updates"].(object); updates["automatic"] == true {
			add("automatic-updates", "Image updates may be applied automatically.")
		}
	}
	return facts
}

// ReachesInternet is the kind of the fact that an isolated application may open
// connections to public addresses.
const ReachesInternet = "internet"

type addFact func(kind, format string, arguments ...any)

func reviewExposure(service object, add addFact) {
	routes := service["routes"].(object)
	for _, name := range slices.Sorted(maps.Keys(routes)) {
		route := routes[name].(object)
		reviewNetworks(route, exposureText(route["exposure"].(object)), add)
		switch route["auth"].(object)["mode"] {
		case "public":
			add("public-route", "Everyone who can reach the NAS can open %s without signing in.", exposureText(route["exposure"].(object)))
		case "upstream":
			add("upstream-route", "The NAS does not ask for a sign-in at %s. The application must do that itself.", exposureText(route["exposure"].(object)))
		}
		if target := route["target"].(object); target["type"] == "unix-http" {
			add("unix-http", "Route %s sends HTTP to the host socket %s.", name, target["socket"])
		}
		proxy, _ := route["proxy"].(object)
		for _, field := range []struct{ key, kind, direction string }{
			{"requestHeaders", "request-headers", "request"},
			{"responseHeaders", "response-headers", "response"},
		} {
			if headers, _ := proxy[field.key].(object); len(headers) != 0 {
				add(field.kind, "Route %s sets %s headers: %s.", name, field.direction, strings.Join(slices.Sorted(maps.Keys(headers)), ", "))
			}
		}
	}
	listeners := service["listeners"].(object)
	for _, name := range slices.Sorted(maps.Keys(listeners)) {
		listener := listeners[name].(object)
		if listener["firewall"] != true {
			continue
		}
		exposure := listener["exposure"].(object)
		port := fmt.Sprint(exposure["port"])
		if exposure["port"] == nil {
			port = fmt.Sprintf("%v-%v", exposure["start"], exposure["end"])
		}
		reviewNetworks(listener, fmt.Sprintf("Port %s/%s", port, listener["protocol"]), add)
		if slices.Contains(stringItems(listener, "networks"), appmodel.LAN) {
			add("open-port", "Port %s/%s is open to the local network without the sign-in of the NAS.", port, listener["protocol"])
		}
	}
}

// reviewNetworks names what is published beyond the local network.
func reviewNetworks(published object, what string, add addFact) {
	for _, network := range stringItems(published, "networks") {
		if network != appmodel.LAN {
			add("network", "%s can be reached from the network %s.", what, network)
		}
	}
}

func exposureText(exposure object) string {
	names := stringItems(exposure, "paths")
	if exposure["type"] == "hostname" {
		names = stringItems(exposure, "hostnames")
		for i := range names {
			names[i] += exposure["path"].(string)
		}
	}
	return strings.Join(names, ", ")
}

func stringItems(value object, key string) []string {
	result := []string{}
	for _, item := range items(value, key) {
		result = append(result, item.(string))
	}
	return result
}

func reviewPrivilege(service, network object, add addFact) {
	runtime, sandbox := service["runtime"].(object), service["sandbox"].(object)
	kind := runtime["type"].(string)
	switch {
	case kind == "systemd":
		add("host-unit", "It is the system unit %s and has all rights that this unit gives it.", runtime["unit"])
	case kind == "vm":
		add("virtual-machine", "Its libvirt definition decides which networks and devices it gets.")
	case sandbox["mode"] == "inherit":
		add("own-sandbox", "Its container source decides whether its files are writable and whether its programs may gain rights, instead of the strict sandbox of the NAS.")
	}
	if sandbox["readOnlyRoot"] == false {
		add("writable-root", "Its programs can write to the container root filesystem.")
	}
	for _, value := range items(service, "storage") {
		attachment := value.(object)
		if attachment["access"] == "write" {
			add("writable-storage", "It declares writable storage %s at %s.", attachment["resource"], attachment["mountPath"])
		}
	}
	if sandbox["userNamespace"] == "host" {
		add("host-users", "Root in its container is the root user of the NAS.")
	}
	if workloadrule.ManagedBridge(true, kind) && network["mode"] == "host" {
		add("host-network", "It shares the network of the NAS, so it also reaches services that listen only on the NAS itself.")
	}
	if network["mode"] == "isolated" {
		reviewNetwork(network, add)
	}
	for _, value := range items(service, "connections") {
		connection := value.(object)
		add("connection", "It can open connections to %s of the application %s.", connection["interface"], connection["service"])
	}
	if classes := stringItems(sandbox, "addCapabilities"); len(classes) != 0 {
		add("extra-capabilities", "It gets extra rights: %s.", strings.Join(classes, ", "))
	}
	if sandbox["noNewPrivileges"] == false {
		add("new-privileges", "Its programs may gain rights through setuid files.")
	}
	for _, value := range items(service["resources"].(object), "accelerators") {
		add("gpu", "It gets direct access to a graphics card (%s).", value.(object)["mode"])
	}
}

// reviewNetwork names what the two switches and the lists of an isolated
// network open. firewallrule.Reach decides how they work together.
func reviewNetwork(network object, add addFact) {
	if network["outboundDefault"] == "allow" {
		add(ReachesInternet, "It can reach public addresses on the internet.")
	}
	if network["lanAccess"] == true {
		add("lan-access", "It can reach the devices of the local network and every other private address.")
	}
	for _, value := range items(network, "allowedEgress") {
		allowed := value.(object)
		ports := "all ports"
		if listed := items(allowed, "ports"); len(listed) != 0 {
			ports = "ports " + strings.Trim(fmt.Sprint(listed), "[]")
		}
		add("allowed-address", "It can reach %s (%s).", allowed["cidr"], ports)
	}
	for _, port := range items(network, "allowedHostPorts") {
		add("host-port", "It can reach port %v of the NAS.", port)
	}
}
