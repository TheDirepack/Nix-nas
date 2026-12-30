package appspec

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

const cockpitSocketRoot = "/run/nas-cockpit-sso"

var applianceSocketRoots = []string{
	cockpitSocketRoot, "/run/caddy", "/run/nas-mcp.sock", "/run/nas-unlock", "/run/nas-setup-api",
	"/run/nas-application-api", "/run/podman", "/run/libvirt", "/run/postgresql", "/run/systemd",
}

func canonicalRoute(value, location string) (string, error) {
	decoded, err := url.PathUnescape(value)
	switch claimrule.Route(value, decoded, err == nil && utf8.ValidString(decoded)) {
	case claimrule.RouteOK: // the decoded path is canonicalized below
	case claimrule.RouteRelative:
		return "", policyError("route-path", location, "route path must be absolute")
	case claimrule.RouteUnsafe:
		return "", policyError("route-wildcard", location, "route contains a wildcard, whitespace, or forbidden character")
	case claimrule.RouteEncoding:
		return "", policyError("route-encoding", location, "route contains an invalid percent escape or UTF-8 sequence")
	case claimrule.RouteUnsafeDecoded:
		return "", policyError("route-wildcard", location, "decoded route contains a wildcard, whitespace, or forbidden character")
	case claimrule.RouteDot:
		return "", policyError("route-path", location, "route cannot contain dot segments")
	}
	canonical := strings.ToLower(filepath.Clean(decoded))
	if claimrule.Outpost(canonical) {
		return "", policyError("route-reserved", location, "route uses the reserved Authentik outpost prefix")
	}
	return canonical, nil
}

// CheckRoutePath applies the route-path rules of validation to a path that a
// projection is about to render: encoding, forbidden bytes, dot segments, the
// Authentik outpost prefix and, on the main site, the appliance's own paths.
func CheckRoutePath(path string, mainSite bool) error {
	canonical, err := canonicalRoute(path, "route path")
	if err != nil {
		return err
	}
	return checkAppliancePath(canonical, "route path", mainSite)
}

func checkAppliancePath(canonical, location string, mainSite bool) error {
	if mainSite && claimrule.Appliance(canonical) {
		return policyError("route-reserved", location, "route uses a path of the appliance itself, such as / or /cockpit")
	}
	return nil
}

// CheckUnixHTTPRoute applies the same socket policy during validation and rendering.
func CheckUnixHTTPRoute(runtime, socket, location string) error {
	// Check the spelling first, even if the socket or an ancestor does not exist.
	if beneath(cockpitSocketRoot, filepath.Clean(socket)) {
		return policyError("cockpit-route", location, "the Cockpit socket belongs to the appliance")
	}
	if _, err := absolutePath(socket, location); err != nil {
		return err
	}
	resolved, err := ResolveExisting(socket)
	if err != nil {
		return documentError("unsafe-path", location, err)
	}
	for _, root := range applianceSocketRoots {
		resolvedRoot, err := ResolveExisting(root)
		if err != nil {
			return documentError("unsafe-path", location, err)
		}
		if beneath(root, socket) || beneath(root, resolved) || beneath(resolvedRoot, resolved) {
			if root == cockpitSocketRoot {
				return policyError("cockpit-route", location, "the Cockpit socket belongs to the appliance")
			}
			return policyError("route-target", location, "the Unix HTTP socket belongs to the appliance")
		}
	}
	if runtime != "systemd" {
		return policyError("route-target", location, "only an adopted systemd unit may route to a Unix HTTP socket")
	}
	return nil
}

func registerRoute(paths map[string]string, canonical, owner, location string) error {
	switch claimrule.Register(slices.Collect(maps.Keys(paths)), canonical) {
	case claimrule.RegisterOK: // the route is claimed below
	case claimrule.RegisterConflict:
		return documentError("route-conflict", location, fmt.Errorf("route already used by %s", paths[canonical]))
	}
	paths[canonical] = owner
	return nil
}

func declareCapabilities(service object, location string) ([]string, error) {
	var listed []string
	for _, entry := range items(service["authorization"].(object), "capabilities") {
		capability := entry.(object)["id"].(string)
		if claimrule.Contains(listed, capability) {
			return nil, policyError("capability-duplicate", location+".authorization.capabilities", "duplicate service capability")
		}
		listed = append(listed, capability)
	}
	return listed, nil
}

func newRouteRegistry() routeRegistry {
	return routeRegistry{site: make(map[string]string), hostnames: make(map[string]map[string]string)}
}

type routeRegistry struct {
	site      map[string]string
	hostnames map[string]map[string]string
}

func (registry routeRegistry) add(serviceID, routeID, runtime string, route object, capabilities []string, enabled bool) error {
	location := "$.services." + serviceID + ".routes." + routeID
	auth := route["auth"].(object)
	mode, _ := auth["mode"].(string)
	capability, _ := auth["capability"].(string)
	switch claimrule.RouteAuth(mode, auth["capability"] != nil, capability, capabilities) {
	case claimrule.AuthOK: // the declared capability is authorized
	case claimrule.AuthMode:
		return policyError("route-auth", location+".auth.mode", "unknown route authentication mode")
	case claimrule.AuthUndeclared:
		return policyError("capability-reference", location+".auth.capability", "undeclared service capability")
	case claimrule.AuthCapability:
		return policyError("route-auth", location+".auth.capability", "only identity-protected routes may name a capability")
	}
	target := route["target"].(object)
	if target["type"] == "unix-http" {
		if err := CheckUnixHTTPRoute(runtime, target["socket"].(string), location+".target.socket"); err != nil {
			return err
		}
	}
	exposure := route["exposure"].(object)
	paths := items(exposure, "paths")
	owner := serviceID + ":" + routeID
	if exposure["type"] == "path" {
		pathLocation := location + ".exposure.paths"
		for _, path := range paths {
			canonical, err := canonicalRoute(path.(string), pathLocation)
			if err != nil {
				return err
			}
			if err := checkAppliancePath(canonical, pathLocation, true); err != nil {
				return err
			}
			if err := registerRoute(registry.site, canonical, owner, pathLocation); err != nil {
				return err
			}
		}
		return nil
	}
	if enabled && mode == "identity" {
		return policyError("route-auth", location+".auth.mode", "Authentik signs users in only on the hostname of the appliance: use a path exposure, or let the application sign its users in with the mode upstream")
	}
	pathLocation := location + ".exposure.path"
	canonical, err := canonicalRoute(exposure["path"].(string), pathLocation)
	if err != nil {
		return err
	}
	for _, hostname := range items(exposure, "hostnames") {
		key := strings.ToLower(hostname.(string))
		sites := registry.hostnames[key]
		if sites == nil {
			sites = make(map[string]string)
			registry.hostnames[key] = sites
		}
		if err := registerRoute(sites, canonical, owner, pathLocation); err != nil {
			return err
		}
	}
	return nil
}

func portNumber(value any) int {
	switch number := value.(type) {
	case json.Number:
		value, _ := strconv.ParseFloat(number.String(), 64)
		return int(value)
	case int:
		return number
	case float64:
		return int(number)
	default:
		return 0
	}
}

func registerListener(claims []workloadrule.PortClaim, listener object, service, id, location string, hostNetwork, ownUsers bool) ([]workloadrule.PortClaim, error) {
	exposure := listener["exposure"].(object)
	first, last := portNumber(exposure["port"]), portNumber(exposure["port"])
	single := exposure["port"] != nil
	if !single {
		first, last = portNumber(exposure["start"]), portNumber(exposure["end"])
	}
	protocol := listener["protocol"].(string)
	switch workloadrule.Listener(single, first, last, listener["targetPort"] != nil, protocol) {
	case workloadrule.ListenerOK: // the port range is open below
	case workloadrule.ListenerRange:
		return nil, policyError("listener-range", location+".exposure", "listener exposure requires ordered port bounds within 1–65535 and equal bounds for a single port")
	case workloadrule.ListenerProtocol:
		return nil, policyError("listener-protocol", location+".protocol", "listener protocol must be tcp or udp")
	case workloadrule.ListenerTargetPort:
		return nil, policyError("listener-target-port", location+".targetPort", "remapping requires a single exposed port")
	case workloadrule.ListenerReserved:
		return nil, policyError("listener-reserved", location+".exposure", "listener claims a port the appliance management plane owns")
	}
	lastDoor := appmodel.ProxyBasicDoor
	if first <= lastDoor && PublicationPort <= last {
		return nil, policyError("listener-reserved", location+".exposure", fmt.Sprintf("Caddy uses the ports %d to %d", PublicationPort, lastDoor))
	}
	// On the host network targetPort becomes a firewalld forward to a host
	// port; in an isolated network it is the container's own port.
	if target := portNumber(listener["targetPort"]); hostNetwork && (firewallrule.ClaimsManagement(target, target, protocol) ||
		PublicationPort <= target && target <= lastDoor) {
		return nil, policyError("listener-reserved", location+".targetPort", "listener redirects to a port the appliance management plane owns")
	}
	bound := first
	if listener["targetPort"] != nil {
		bound = portNumber(listener["targetPort"])
	}
	if hostNetwork && ownUsers && bound < 1024 {
		return nil, policyError("listener-privileged", location, fmt.Sprintf("the container cannot take port %d of the NAS, because its root user is not that of the NAS: set targetPort to a port from 1024, give the application a network of its own, or set sandbox.userNamespace to host", bound))
	}
	claim := workloadrule.PortClaim{Protocol: protocol, First: first, Last: last, Owner: service + ":" + id}
	if i := workloadrule.Overlap(claims, claim); i >= 0 {
		return nil, documentError("listener-conflict", location+".exposure", fmt.Errorf("listener %s/%d conflicts with %s", protocol, max(first, claims[i].First), claims[i].Owner))
	}
	return append(claims, claim), nil
}

func validateRoutesAndListeners(services, profiles object, ids []string) error {
	enabledRoutes := newRouteRegistry()
	var claims []workloadrule.PortClaim
	for _, id := range ids {
		service := services[id].(object)
		location := "$.services." + id
		capabilities, err := declareCapabilities(service, location)
		if err != nil {
			return err
		}
		// A disabled application publishes nothing, so it blocks no path and no
		// port of the application that replaces it.
		registry, serviceClaims := enabledRoutes, claims
		enabled := service["enabled"] != false
		if !enabled {
			registry, serviceClaims = newRouteRegistry(), nil
		}
		exposures := service["routes"].(object)
		for _, routeID := range slices.Sorted(maps.Keys(exposures)) {
			if err := registry.add(id, routeID, service["runtime"].(object)["type"].(string), exposures[routeID].(object), capabilities, enabled); err != nil {
				return err
			}
		}
		bindings := service["listeners"].(object)
		mode := servicePolicy(service, profiles)["mode"]
		hostNetwork := mode != "isolated" && mode != "none"
		for _, listenerID := range slices.Sorted(maps.Keys(bindings)) {
			serviceClaims, err = registerListener(serviceClaims, bindings[listenerID].(object), id, listenerID, location+".listeners."+listenerID, hostNetwork, ownsUsers(service))
			if err != nil {
				return err
			}
		}
		if enabled {
			claims = serviceClaims
		}
	}
	return checkPublications(services, profiles, ids)
}

// checkPublications refuses, before anything is applied, a route that Caddy
// cannot reach through a publication, and two publications of one address.
func checkPublications(services, profiles object, ids []string) error {
	owners := make(map[string]string)
	for _, id := range ids {
		service := services[id].(object)
		if service["enabled"] == false || servicePolicy(service, profiles)["mode"] != "isolated" {
			continue
		}
		exposures := service["routes"].(object)
		for _, routeID := range slices.Sorted(maps.Keys(exposures)) {
			route := exposures[routeID].(object)
			target := route["target"].(object)
			location := "$.services." + id + ".routes." + routeID + ".target"
			if target["type"] == "unix-http" {
				return policyError("route-target", location, "Caddy reaches a container with a network of its own only over HTTP or HTTPS")
			}
			if !Loopback(target["host"].(string)) {
				return policyError("route-target", location+".host", "a route of an application with a network of its own leads to its own container: remove host")
			}
			container, _ := route["runtimeTarget"].(string)
			endpoint := fmt.Sprintf("%s port %d", strings.Trim(id+":"+container, ":"), portNumber(target["port"]))
			address := Publication(id, container, portNumber(target["port"]))
			if owner := owners[address]; owner != "" && owner != endpoint {
				return documentError("publication-conflict", location, fmt.Errorf("%s has the internal address of %s; rename one of the applications", endpoint, owner))
			}
			owners[address] = endpoint
		}
	}
	return nil
}
