package v2spec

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

	"golang.org/x/text/cases"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/v2policy"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
	"github.com/TheDirepack/Nix-nas/go/internal/v2service"
)

const (
	cockpitService = "cockpit"
	cockpitSocket  = "/run/nas-cockpit-sso"
)

// A route the seed once placed outside its per-application prefix. Only the
// exact seeded shape is moved; an administrator's own edits stay for validation.
type legacyRoutePath struct {
	service, route, from, to string
	strips                   bool
}

var legacyRoutePaths = []legacyRoutePath{
	{service: cockpitService, route: "console", from: "/console", to: v2request.CockpitPath},
	{route: "dav", from: "/dav", to: "/shares/dav", strips: true},
}

// retireLegacyRoutePaths moves seeded root-level routes under their application
// prefix. The declared document is returned unchanged when nothing is seeded.
func retireLegacyRoutePaths(document map[string]any) map[string]any {
	services, ok := document["services"].(object)
	if !ok {
		return document
	}
	migrations := legacyRouteMigrations(services)
	if len(migrations) == 0 {
		return document
	}
	migrated := cloneValue(document).(object)
	for _, migration := range migrations {
		service, ok := migrated["services"].(object)[migration.service].(object)
		if !ok {
			continue
		}
		route, ok := service["routes"].(object)[migration.route].(object)
		if !ok {
			continue
		}
		moveLegacyRoute(route, migration.path)
	}
	return migrated
}

type legacyRouteMigration struct {
	service, route string
	path           legacyRoutePath
}

func legacyRouteMigrations(services object) []legacyRouteMigration {
	var migrations []legacyRouteMigration
	for serviceID, value := range services {
		service, ok := value.(object)
		if !ok {
			continue
		}
		routes, ok := service["routes"].(object)
		if !ok {
			continue
		}
		for _, path := range legacyRoutePaths {
			if path.service != "" && path.service != serviceID {
				continue
			}
			if route, ok := routes[path.route].(object); ok && seededLegacyRouteShape(route, path) {
				migrations = append(migrations, legacyRouteMigration{service: serviceID, route: path.route, path: path})
			}
		}
	}
	return migrations
}

func moveLegacyRoute(route object, path legacyRoutePath) {
	route["exposure"].(object)["paths"] = []any{path.to}
	if proxy, ok := route["proxy"].(object); ok {
		if proxy["stripPrefix"] == path.from {
			proxy["stripPrefix"] = path.to
		}
		if headers, ok := proxy["requestHeaders"].(object); ok && headers["X-Forwarded-Prefix"] == path.from {
			headers["X-Forwarded-Prefix"] = path.to
		}
	}
}

func seededLegacyRouteShape(route object, path legacyRoutePath) bool {
	exposure, ok := route["exposure"].(object)
	if !ok || exposure["type"] != "path" {
		return false
	}
	paths, ok := exposure["paths"].([]any)
	if !ok || len(paths) != 1 || paths[0] != path.from {
		return false
	}
	if !path.strips {
		return true
	}
	proxy, ok := route["proxy"].(object)
	return ok && proxy["stripPrefix"] == path.from
}

func canonicalRoute(value, location string) (string, error) {
	decoded, err := url.PathUnescape(value)
	switch v2policy.Route(value, decoded, err == nil && utf8.ValidString(decoded)) {
	case v2policy.RouteOK: // the decoded path is canonicalized below
	case v2policy.RouteRelative:
		return "", policyError("route-path", location, "route path must be absolute")
	case v2policy.RouteUnsafe:
		return "", policyError("route-wildcard", location, "route contains a wildcard, whitespace, or forbidden character")
	case v2policy.RouteEncoding:
		return "", policyError("route-encoding", location, "route contains an invalid percent escape or UTF-8 sequence")
	case v2policy.RouteUnsafeDecoded:
		return "", policyError("route-wildcard", location, "decoded route contains a wildcard, whitespace, or forbidden character")
	case v2policy.RouteDot:
		return "", policyError("route-path", location, "route cannot contain dot segments")
	}
	canonical := cases.Fold().String(filepath.Clean(decoded))
	if v2policy.Outpost(canonical) {
		return "", policyError("route-reserved", location, "route uses the reserved Authentik outpost prefix")
	}
	return canonical, nil
}

// CheckRoutePath applies the route-path rules of validation to a path that a
// projection is about to render: encoding, forbidden bytes, dot segments, the
// Authentik outpost prefix and, unless cockpit, the Cockpit prefix.
func CheckRoutePath(path string, cockpit bool) error {
	canonical, err := canonicalRoute(path, "route path")
	if err != nil {
		return err
	}
	if v2policy.Reserved(v2request.CockpitPath, canonical, cockpit) {
		return policyError("route-reserved", "route path", "route uses the reserved Cockpit prefix")
	}
	return nil
}

func cockpitTarget(target object, location string) (bool, error) {
	if target["type"] != "unix-http" {
		return false, nil
	}
	socket := target["socket"].(string)
	if strings.HasPrefix(socket, "/") && beneath(cockpitSocket, filepath.Clean(socket)) {
		return true, nil
	}
	lexical, err := absolutePath(socket, location)
	if err != nil {
		return false, err
	}
	resolved, err := ResolveExisting(lexical)
	if err != nil {
		return false, documentError("unsafe-path", location, err)
	}
	return beneath(cockpitSocket, resolved), nil
}

func registerRoute(paths map[string]string, canonical, owner, location string) error {
	switch v2policy.Register(slices.Collect(maps.Keys(paths)), canonical) {
	case v2policy.RegisterOK: // the route is claimed below
	case v2policy.RegisterConflict:
		return documentError("route-conflict", location, fmt.Errorf("route already used by %s", paths[canonical]))
	case v2policy.RegisterOverlap:
		return policyError("route-overlap", location, "a root route overlaps another route on the same site")
	}
	paths[canonical] = owner
	return nil
}

func declareCapabilities(service object, location string) ([]string, error) {
	var listed []string
	for _, entry := range items(service["authorization"].(object), "capabilities") {
		capability := entry.(object)["id"].(string)
		if v2policy.Contains(listed, capability) {
			return nil, policyError("capability-duplicate", location+".authorization.capabilities", "duplicate service capability")
		}
		listed = append(listed, capability)
	}
	return listed, nil
}

type routeRegistry struct {
	site      map[string]string
	hostnames map[string]map[string]string
}

func (registry routeRegistry) add(serviceID, routeID string, route object, capabilities []string) error {
	location := "$.services." + serviceID + ".routes." + routeID
	auth := route["auth"].(object)
	mode, _ := auth["mode"].(string)
	capability, _ := auth["capability"].(string)
	switch v2policy.RouteAuth(mode, auth["capability"] != nil, capability, capabilities) {
	case v2policy.AuthOK: // the declared capability is authorized
	case v2policy.AuthMode:
		return policyError("route-auth", location+".auth.mode", "unknown route authentication mode")
	case v2policy.AuthUndeclared:
		return policyError("capability-reference", location+".auth.capability", "undeclared service capability")
	case v2policy.AuthCapability:
		return policyError("route-auth", location+".auth.capability", "only identity-protected routes may name a capability")
	}
	target := route["target"].(object)
	cockpit, err := cockpitTarget(target, location+".target.socket")
	if err != nil {
		return err
	}
	exposure := route["exposure"].(object)
	paths := items(exposure, "paths")
	if cockpit {
		request := v2request.CockpitRoute{
			Service: serviceID, Exposure: exposure["type"].(string), AuthMode: auth["mode"].(string), PathCount: len(paths),
		}
		request.Capability, _ = auth["capability"].(string)
		if len(paths) == 1 {
			request.Path = paths[0].(string)
		}
		if !request.Allowed() {
			return policyError("cockpit-route", location, "Cockpit requires its platform path and identity admin capability")
		}
	}
	owner := serviceID + ":" + routeID
	if exposure["type"] == "path" {
		pathLocation := location + ".exposure.paths"
		for _, path := range paths {
			canonical, err := canonicalRoute(path.(string), pathLocation)
			if err != nil {
				return err
			}
			if v2policy.Reserved(v2request.CockpitPath, canonical, cockpit) {
				return policyError("route-reserved", pathLocation, "route uses the reserved Cockpit prefix")
			}
			if err := registerRoute(registry.site, canonical, owner, pathLocation); err != nil {
				return err
			}
		}
		return nil
	}
	pathLocation := location + ".exposure.path"
	canonical, err := canonicalRoute(exposure["path"].(string), pathLocation)
	if err != nil {
		return err
	}
	for _, hostname := range items(exposure, "hostnames") {
		key := cases.Fold().String(hostname.(string))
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

type socketKey struct {
	protocol string
	port     int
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

func registerListener(listeners map[socketKey]string, listener object, owner, location string, hostNetwork bool) error {
	exposure := listener["exposure"].(object)
	first, last := portNumber(exposure["port"]), portNumber(exposure["port"])
	single := exposure["port"] != nil
	if !single {
		first, last = portNumber(exposure["start"]), portNumber(exposure["end"])
	}
	protocol := listener["protocol"].(string)
	switch v2service.Listener(single, first, last, listener["targetPort"] != nil, protocol) {
	case v2service.ListenerOK: // the port range is open below
	case v2service.ListenerRange:
		return policyError("listener-range", location+".exposure", "listener exposure requires ordered port bounds within 1–65535 and equal bounds for a single port")
	case v2service.ListenerProtocol:
		return policyError("listener-protocol", location+".protocol", "listener protocol must be tcp or udp")
	case v2service.ListenerTargetPort:
		return policyError("listener-target-port", location+".targetPort", "remapping requires a single exposed port")
	case v2service.ListenerReserved:
		return policyError("listener-reserved", location+".exposure", "listener claims a port the appliance management plane owns")
	}
	// On the host network targetPort becomes a firewalld forward to a host
	// port; in an isolated network it is the container's own port.
	if target := listener["targetPort"]; hostNetwork && target != nil && firewallrule.ClaimsManagement(portNumber(target), portNumber(target), protocol) {
		return policyError("listener-reserved", location+".targetPort", "listener redirects to a port the appliance management plane owns")
	}
	for port := first; port <= last; port++ {
		key := socketKey{protocol: protocol, port: port}
		if previous := listeners[key]; previous != "" {
			return documentError("listener-conflict", location+".exposure", fmt.Errorf("listener %s/%d conflicts with %s", protocol, port, previous))
		}
		listeners[key] = owner
	}
	return nil
}

func validateRoutesAndListeners(services, profiles object, ids []string) error {
	routes := routeRegistry{site: make(map[string]string), hostnames: make(map[string]map[string]string)}
	listeners := make(map[socketKey]string)
	for _, id := range ids {
		service := services[id].(object)
		location := "$.services." + id
		capabilities, err := declareCapabilities(service, location)
		if err != nil {
			return err
		}
		exposures := service["routes"].(object)
		for _, routeID := range slices.Sorted(maps.Keys(exposures)) {
			if err := routes.add(id, routeID, exposures[routeID].(object), capabilities); err != nil {
				return err
			}
		}
		bindings := service["listeners"].(object)
		mode := servicePolicy(service, profiles)["mode"]
		hostNetwork := mode != "isolated" && mode != "none"
		for _, listenerID := range slices.Sorted(maps.Keys(bindings)) {
			if err := registerListener(listeners, bindings[listenerID].(object), id+":"+listenerID, location+".listeners."+listenerID, hostNetwork); err != nil {
				return err
			}
		}
	}
	return checkPublications(services, profiles, ids, listeners)
}

type publication struct {
	service string
	route   string
	port    int
}

func checkPublications(services, profiles object, ids []string, listeners map[socketKey]string) error {
	owners := make(map[int]map[string]string)
	register := func(port int, service, owner string) {
		if owners[port] == nil {
			owners[port] = make(map[string]string)
		}
		owners[port][service] = owner
	}
	for key, owner := range listeners {
		if key.protocol == "tcp" {
			service, _, _ := strings.Cut(owner, ":")
			register(key.port, service, owner)
		}
	}
	var isolated []publication
	for _, id := range ids {
		service := services[id].(object)
		policy := servicePolicy(service, profiles)
		mode, _ := policy["mode"].(string)
		if mode == "" {
			mode = "host"
		}
		if mode == "host" {
			bindings := service["listeners"].(object)
			for _, listenerID := range slices.Sorted(maps.Keys(bindings)) {
				listener := bindings[listenerID].(object)
				if listener["protocol"] == "tcp" && listener["targetPort"] != nil {
					register(portNumber(listener["targetPort"]), id, id+":"+listenerID)
				}
			}
		}
		exposures := service["routes"].(object)
		for _, routeID := range slices.Sorted(maps.Keys(exposures)) {
			target := exposures[routeID].(object)["target"].(object)
			if target["type"] != "http" && target["type"] != "https" {
				continue
			}
			host := target["host"].(string)
			if mode == "host" {
				host = strings.ToLower(host)
			}
			if host != "127.0.0.1" && host != "localhost" && host != "::1" {
				continue
			}
			port := portNumber(target["port"])
			switch mode {
			case "isolated":
				isolated = append(isolated, publication{id, routeID, port})
			case "host":
				register(port, id, id+":"+routeID)
			}
		}
	}
	for _, entry := range isolated {
		for _, service := range slices.Sorted(maps.Keys(owners[entry.port])) {
			if service != entry.service {
				location := "$.services." + entry.service + ".routes." + entry.route + ".target.port"
				return documentError("route-port-conflict", location, fmt.Errorf("isolated TCP/%d conflicts with %s", entry.port, owners[entry.port][service]))
			}
		}
		register(entry.port, entry.service, entry.service+":"+entry.route)
	}
	return nil
}
