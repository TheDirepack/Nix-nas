// Package caddy renders the routes of the applications for Caddy.
package caddy

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// identityStreamLimit closes a WebSocket after this time. Caddy checks access
// only when the stream opens, so this bounds how long a revoked user keeps one.
const identityStreamLimit = "8h"

const pathSnippet = "nas_v2_managed_paths"

// The shared proxy policy (services/nas_policy/proxy-policy.caddy) defines
// these snippets. It is loaded before the generated file.
const (
	siteSnippet    = "nas_site_policy"
	sessionSnippet = "nas_strip_session"
)

type serviceState struct {
	Enabled bool
	Runtime struct{ Type string }
}

// State is the part of the compiled state that the routes need.
type State struct {
	Services map[string]serviceState
	Derived  struct {
		Routes   []appmodel.Route
		Networks map[string]firewallrule.Network
		SignIns  map[string]struct {
			Scim  *appmodel.SignInScim
			Basic *appmodel.SignInBasic
		}
	}
}

type Policy struct {
	IdentityHeaders []string
	Upstream        string
}

type routePlacement struct {
	route          appmodel.Route
	hostname, path string
	runtime        string
	// doors are the ports of Caddy on which the route answers, or nil when the
	// LAN is the only network.
	doors []int
	// basic is true when the route uses Authentik proxy-basic forward-auth.
	basic bool
}

const lanDoor = 443

// HeldDirectory has a file with the name of each application that an update
// prepares. Its users wait until the new version is proven, so nothing that they
// enter is lost when the previous version returns.
const HeldDirectory = "/run/nas-control/held"

// doors lists the ports of Caddy that serve the networks of a route. A network
// that the appliance no longer has serves nothing: the compiler lets such a
// route through only after a boot, for an application that it leaves out.
func (state State) doors(route appmodel.Route) []int {
	doors := []int{}
	for _, name := range route.Networks {
		if network, known := state.Derived.Networks[name]; known {
			doors = append(doors, firewallrule.Door(network.ID))
		} else if name == appmodel.LAN {
			doors = append(doors, lanDoor)
		}
	}
	slices.Sort(doors)
	return doors
}

func (p routePlacement) matcher(suffix string) string {
	base := fmt.Sprintf("v2_%s_%s_%s", p.route.Service, p.route.Route, suffix)
	return strings.ReplaceAll(base, "-", "_")
}

func caddyPathDepth(path string) int {
	if path == "" {
		return 0
	}
	return strings.Count(path, "/") + 1
}

func compareCaddyPlacement(a, b routePlacement) int {
	trimmedA := strings.Trim(a.path, "/")
	trimmedB := strings.Trim(b.path, "/")
	// More specific paths must run first to keep parent routes from shadowing them.
	return cmp.Or(cmp.Compare(strings.ToLower(a.hostname), strings.ToLower(b.hostname)),
		cmp.Compare(caddyPathDepth(trimmedB), caddyPathDepth(trimmedA)),
		cmp.Compare(utf8.RuneCountInString(trimmedB), utf8.RuneCountInString(trimmedA)),
		cmp.Compare(a.path, b.path), cmp.Compare(a.route.Service, b.route.Service), cmp.Compare(a.route.Route, b.route.Route))
}

func caddyPathPatterns(path string, mainSite bool) ([]string, error) {
	if err := appspec.CheckRoutePath(path, mainSite); err != nil {
		return nil, fmt.Errorf("unsafe route path %q: %w", path, err)
	}
	if !strings.HasPrefix(path, "/") || !nativerule.SafeDirectiveValue(path) || strings.ContainsAny(path, "{}*") {
		return nil, fmt.Errorf("unsafe route path %q", path)
	}
	const outpost = "/outpost.goauthentik.io"
	folded := strings.ToLower(path)
	if folded == outpost || strings.HasPrefix(folded, outpost+"/") {
		return nil, fmt.Errorf("route path %q uses the reserved Authentik outpost prefix", path)
	}
	if path == "/" {
		return []string{"/*"}, nil
	}
	if strings.HasSuffix(path, "/") {
		return []string{path, strings.TrimRight(path, "/"), path + "*"}, nil
	}
	return []string{path, path + "/*"}, nil
}

// quoteTokens quotes values for a Caddyfile and keeps the first refusal.
type quoteTokens struct{ err error }

func (tokens *quoteTokens) quote(value string) string {
	token, ok := nativerule.QuoteCaddy(value)
	if !ok && tokens.err == nil {
		tokens.err = fmt.Errorf("Caddy value %q contains both a backslash and a backquote", value)
	}
	return string(token)
}

func caddyRouteUpstream(route appmodel.Route, runtime string) (string, error) {
	if route.Target.Type == "unix-http" {
		if err := appspec.CheckUnixHTTPRoute(runtime, route.Target.Socket, "target.socket"); err != nil {
			return "", err
		}
	}
	if route.OnDemandWake {
		name, err := appmodel.ActivationName(route.Service, route.Route)
		if err != nil {
			return "", err
		}
		return "unix/" + appmodel.ActivationRoot + name + ".sock", nil
	}
	switch route.Target.Type {
	case "http", "https":
		host := route.Target.Host
		if !nativerule.SafeCaddyWord(host) || strings.ContainsAny(host, "/@") || route.Target.Port < 1 || route.Target.Port > 65535 {
			return "", fmt.Errorf("unsafe upstream host or port for %q", route.Service)
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(route.Target.Port)), nil
	case "unix-http":
		socket, err := syspath.NewAbs(route.Target.Socket)
		if err == nil && nativerule.SafeCaddyWord(socket.String()) {
			return "unix/" + socket.String(), nil
		}
		return "", errors.New("Unix HTTP target socket must be an absolute safe path")
	default:
		return "", fmt.Errorf("unsupported route target type %q", route.Target.Type)
	}
}

func caddyGroupPattern(group string) string {
	return strings.NewReplacer(`\.`, "[.]", "-", "[-]").Replace(regexp.QuoteMeta(group))
}

// caddyGroupsPattern matches an X-Authentik-Groups value that names one of
// groups as a whole "|"-separated entry. Authentik separates groups only with
// "|", so a group named "x, nas_admin" never passes for nas_admin.
func caddyGroupsPattern(groups ...string) string {
	patterns := make([]string, len(groups))
	for i := 0; i < len(groups); i++ {
		group := groups[i]
		patterns[i] = caddyGroupPattern(group)
	}
	return "(^|[|])(" + strings.Join(patterns, "|") + ")([|]|$)"
}

func validateCaddyHeaders(values map[string]string) error {
	for _, name := range slices.Sorted(maps.Keys(values)) {
		if !nativerule.SafeHeaderName(name) {
			return fmt.Errorf("unsafe HTTP header name %q", name)
		}
		if !nativerule.SafeHeaderValue(values[name]) {
			return fmt.Errorf("HTTP header %s may contain only %s placeholders and no control characters", name, nativerule.RequestPlaceholder+"*}")
		}
	}
	return nil
}

func (policy Policy) stripIdentity(out *strings.Builder) {
	for _, header := range policy.IdentityHeaders {
		fmt.Fprintf(out, "      request_header -%s\n", header)
	}
	// CGI and WSGI backends read Remote_User as Remote-User.
	out.WriteString("      request_header -Remote_*\n      request_header -X_Authentik_*\n")
}

func (policy Policy) forwardAuth(out *strings.Builder) {
	policy.writeForwardAuth(out, policy.Upstream, "X-Authentik-Username X-Authentik-Groups X-Authentik-Name X-Authentik-Email X-Authentik-Uid")
}

func (policy Policy) forwardAuthBasic(out *strings.Builder) {
	upstream := "127.0.0.1:" + strconv.Itoa(appmodel.ProxyBasicDoor)
	policy.writeForwardAuth(out, upstream, "X-Authentik-Username X-Authentik-Groups X-Authentik-Name X-Authentik-Email X-Authentik-Uid Authorization")
}

func (policy Policy) writeForwardAuth(out *strings.Builder, upstream, copyHeaders string) {
	fmt.Fprintf(out, `      forward_auth %s {
        uri "/outpost.goauthentik.io/auth/caddy"
        header_up X-Original-URL {http.request.scheme}://{http.request.hostport}{http.request.orig_uri}
        header_up X-Forwarded-Proto {scheme}
        header_up X-Forwarded-Host {http.request.hostport}
        header_up X-Forwarded-Uri {uri}
        copy_headers %s
      }
`, upstream, copyHeaders)
}

func routeFaultError(route appmodel.Route, fault routerule.Fault, static, trusted []string, at int) error {
	switch fault {
	case routerule.FaultNone:
		return nil
	case routerule.FaultAuthMode:
		return fmt.Errorf("unknown V2 route auth mode %q", route.AuthMode)
	case routerule.FaultStaticLead:
		return fmt.Errorf("unsafe Caddy request header name %q", static[at])
	case routerule.FaultStaticIdentity:
		return fmt.Errorf("static request header may not overwrite identity or forwarding header %s", static[at])
	case routerule.FaultTrustedAuth:
		return errors.New("trustedIdentityHeaders requires identity route authentication")
	case routerule.FaultTrustedUnknown:
		return fmt.Errorf("unsupported trusted identity header %q", trusted[at])
	case routerule.FaultOnDemandUpstream:
		return fmt.Errorf("on-demand service %q uses upstream-native authentication; authorization must happen before native socket activation", route.Service)
	case routerule.FaultStaticAuthorization:
		return fmt.Errorf("static request header %s may not overwrite proxy-basic Authorization header", static[at])
	}
	return nil
}

func (policy Policy) writeRoute(out *strings.Builder, placement routePlacement, suffix string) error {
	patterns, err := caddyPathPatterns(placement.path, placement.hostname == "")
	if err != nil {
		return err
	}
	route := placement.route
	proxy := route.Proxy
	for _, headers := range []map[string]string{proxy.RequireHeaders, proxy.RequestHeaders, proxy.ResponseHeaders} {
		if err := validateCaddyHeaders(headers); err != nil {
			return err
		}
	}
	for _, name := range proxy.RemoveRequestHeaders {
		if !nativerule.SafeHeaderName(name) {
			return fmt.Errorf("unsafe HTTP header name %q", name)
		}
	}
	required, static := slices.Sorted(maps.Keys(proxy.RequireHeaders)), slices.Sorted(maps.Keys(proxy.RequestHeaders))
	realIP := false
	static = slices.DeleteFunc(static, func(name string) bool {
		if strings.EqualFold(name, "X-Real-IP") && proxy.RequestHeaders[name] == "{http.request.remote.host}" {
			// Existing routes may ask the proxy to synthesize the peer address.
			realIP = true
			return true
		}
		return false
	})
	authMode, requiredCapability := route.AuthMode, route.RequiredCapability
	if placement.basic {
		authMode = "proxy-basic"
		requiredCapability = "application." + route.Service + ".access"
	}
	shape, fault, at := routerule.Admit(authMode, route.OnDemandWake, static, proxy.TrustedIdentityHeaders,
		policy.IdentityHeaders, len(required), len(proxy.RemoveRequestHeaders), proxy.StripPrefix != "" || proxy.AddPrefix != "")
	if fault != routerule.FaultNone {
		return routeFaultError(route, fault, static, proxy.TrustedIdentityHeaders, at)
	}
	if shape.Auth == routerule.Identity || shape.Auth == routerule.ProxyBasic {
		if _, ok := routerule.OwnCapability(requiredCapability, route.Service); !ok {
			return errors.New("identity route is missing its compiled required capability")
		}
	}
	if proxy.StripPrefix != "" && (!nativerule.SafeDirectiveValue(proxy.StripPrefix) || strings.ContainsAny(proxy.StripPrefix, "{}")) {
		return errors.New("stripPrefix may not contain control characters or Caddy placeholders")
	}
	if proxy.AddPrefix != "" {
		// Caddy reads the prefix as part of a URI and of a regular expression's replacement.
		_, err := syspath.NewAbs(proxy.AddPrefix)
		if err != nil || proxy.AddPrefix == "/" || !nativerule.SafeCaddyWord(proxy.AddPrefix) || strings.ContainsAny(proxy.AddPrefix, "?%$") {
			return errors.New("addPrefix must be a plain path without a slash at its end")
		}
	}
	upstream, err := caddyRouteUpstream(route, placement.runtime)
	if err != nil {
		return err
	}
	var tokens quoteTokens
	matcher := placement.matcher(suffix)
	paths := "path"
	for _, path := range patterns {
		paths += " " + tokens.quote(path)
	}
	if placement.doors == nil {
		fmt.Fprintf(out, "  @%s %s\n", matcher, paths)
	} else {
		fmt.Fprintf(out, "  @%s {\n    %s\n    vars {http.request.local.port}", matcher, paths)
		for _, door := range placement.doors {
			fmt.Fprintf(out, " %d", door)
		}
		out.WriteString("\n  }\n")
	}
	fmt.Fprintf(out, "  handle @%s {\n    route {\n", matcher)
	held := placement.matcher("held")
	fmt.Fprintf(out, "      @%s file {\n        root %s\n        try_files /%s\n      }\n", held, HeldDirectory, route.Service)
	fmt.Fprintf(out, "      header @%s Retry-After 30\n      respond @%s \"This application is being updated. Try again in a few minutes.\" 503\n", held, held)
	if bare := strings.TrimRight(placement.path, "/"); bare != "" && (bare != placement.path || strings.TrimRight(proxy.StripPrefix, "/") == bare) {
		// Without the slash the browser looks for the files of the page one folder
		// too high. Only here can the application not lead back to the short address.
		// Programs such as WebDAV clients do not ask for HTML, and some of them
		// follow no redirect.
		slash := placement.matcher("slash")
		fmt.Fprintf(out, "      @%s {\n        method GET\n        header Accept *text/html*\n        path %s\n        vars {http.request.uri.query} \"\"\n      }\n      redir @%s %s 308\n",
			slash, tokens.quote(bare), slash, tokens.quote(bare+"/"))
	}
	missingIdentity := placement.matcher("missing_identity")
	missingCapability := placement.matcher("missing_capability")
	for k := 0; k < routerule.Len(shape); k++ {
		step := routerule.At(shape, k)
		switch step.Kind {
		case routerule.StripIdentity:
			policy.stripIdentity(out)
			if shape.Auth == routerule.ProxyBasic {
				out.WriteString("      request_header -Authorization\n")
			}
		case routerule.RequireHeader:
			gate := placement.matcher("missing_required_" + strconv.Itoa(step.Index))
			fmt.Fprintf(out, "      @%s {\n        not header %s %s\n      }\n      respond @%s 403\n",
				gate, required[step.Index], tokens.quote(proxy.RequireHeaders[required[step.Index]]), gate)
		case routerule.ForwardAuth:
			if shape.Auth == routerule.ProxyBasic {
				policy.forwardAuthBasic(out)
			} else {
				policy.forwardAuth(out)
			}
		case routerule.DenyWithoutIdentity:
			fmt.Fprintf(out, "      @%s not header X-Authentik-Username *\n      respond @%s 403\n", missingIdentity, missingIdentity)
		case routerule.DenyWithoutCapability:
			fmt.Fprintf(out, "      @%s {\n        not header_regexp X-Authentik-Groups %s\n      }\n      respond @%s \"Your account does not have access to this application. Ask a NAS administrator for access.\" 403\n",
				missingCapability, tokens.quote(caddyGroupsPattern(requiredCapability, nascommon.AdminGroup)), missingCapability)
		case routerule.SetRemoteHeaders:
			out.WriteString(`      request_header Remote-User {http.request.header.X-Authentik-Username}
      request_header Remote-Groups {http.request.header.X-Authentik-Groups}
      request_header Remote-Name {http.request.header.X-Authentik-Name}
      request_header Remote-Email {http.request.header.X-Authentik-Email}
      request_header Remote-UID {http.request.header.X-Authentik-Uid}
`)
		case routerule.DenyWithoutBasicAuth:
			missingBasic := placement.matcher("missing_basic")
			fmt.Fprintf(out, "      @%s not header_regexp Authorization %s\n      respond @%s 403\n",
				missingBasic, tokens.quote("^Basic[[:space:]]+[A-Za-z0-9+/]+=*$"), missingBasic)
			policy.stripIdentity(out)
		case routerule.StripSession:
			out.WriteString("      import " + sessionSnippet + "\n")
		case routerule.RemoveHeader:
			fmt.Fprintf(out, "      request_header -%s\n", proxy.RemoveRequestHeaders[step.Index])
		case routerule.StaticHeader:
			fmt.Fprintf(out, "      request_header %s %s\n", static[step.Index], tokens.quote(proxy.RequestHeaders[static[step.Index]]))
		case routerule.StripPrefix:
			if proxy.StripPrefix != "" {
				fmt.Fprintf(out, "      uri strip_prefix %s\n", tokens.quote(proxy.StripPrefix))
			}
			if proxy.AddPrefix != "" {
				fmt.Fprintf(out, "      rewrite * %s\n", tokens.quote(proxy.AddPrefix+"{http.request.uri}"))
				// A WebDAV MOVE or COPY names its target in this header.
				target := "^([A-Za-z][A-Za-z0-9+.-]*://[^/]+)?(?i:" + regexp.QuoteMeta(strings.TrimRight(proxy.StripPrefix, "/")) + ")(/|$)"
				fmt.Fprintf(out, "      request_header Destination %s %s\n", tokens.quote(target), tokens.quote("$1"+proxy.AddPrefix+"$2"))
			}
		case routerule.Proxy:
			fmt.Fprintf(out, "      reverse_proxy %s {\n", upstream)
			if realIP {
				out.WriteString("        header_up X-Real-IP {http.request.remote.host}\n")
			}
			for _, name := range slices.Sorted(maps.Keys(proxy.ResponseHeaders)) {
				fmt.Fprintf(out, "        header_down %s %s\n", name, tokens.quote(proxy.ResponseHeaders[name]))
			}
			if route.AuthMode == "identity" || placement.basic {
				fmt.Fprintf(out, "        stream_timeout %s\n", identityStreamLimit)
			}
			if route.Target.Type == "https" {
				out.WriteString("        transport http {\n          tls\n        }\n")
			}
			out.WriteString("      }\n")
		}
	}
	out.WriteString("    }\n  }\n")
	return tokens.err
}

func (policy Policy) writeHostnameSite(out *strings.Builder, placements []routePlacement, start int) error {
	var doors []int
	for _, placement := range placements {
		doors = append(doors, placement.doors...)
	}
	slices.Sort(doors)
	site := "https://" + placements[0].hostname
	addresses := []string{}
	for _, door := range slices.Compact(doors) {
		addresses = append(addresses, site+":"+strconv.Itoa(door))
	}
	if len(addresses) == 0 {
		addresses = []string{site}
	}
	fmt.Fprintf(out, "\n%s {\n  tls internal\n  header {\n    -Server\n    ?X-Content-Type-Options \"nosniff\"\n  }\n  import %s\n", strings.Join(addresses, ", "), siteSnippet)
	if slices.ContainsFunc(placements, func(p routePlacement) bool { return p.basic }) {
		fmt.Fprintf(out, `  @authentikOutpost path /outpost.goauthentik.io/*
  handle @authentikOutpost {
    reverse_proxy 127.0.0.1:%d {
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-For {remote_host}
    }
  }
`, appmodel.ProxyBasicDoor)
	}
	for i, placement := range placements {
		if err := policy.writeRoute(out, placement, "hostpath_"+strconv.Itoa(start+i)); err != nil {
			return err
		}
	}
	out.WriteString("}\n")
	return nil
}

func locateCaddyRoutes(state State, lanHost string) ([]routePlacement, error) {
	if state.Services == nil || state.Derived.Routes == nil {
		return nil, errors.New("effective V2 document is missing compiled routes")
	}
	var locations []routePlacement
	for _, route := range state.Derived.Routes {
		service := state.Services[route.Service]
		if !service.Enabled {
			continue
		}
		if !routerule.ValidID(route.Service) || !routerule.ValidID(route.Route) {
			return nil, errors.New("invalid service or route identifier")
		}
		doors := state.doors(route)
		if len(doors) == 0 {
			continue
		}
		if len(state.Derived.Networks) == 0 {
			doors = nil
		}
		switch route.Exposure.Type {
		case "path":
			for _, path := range route.Exposure.Paths {
				locations = append(locations, routePlacement{route: route, runtime: service.Runtime.Type, path: path, doors: doors})
			}
		case "hostname":
			// The embedded sign-in outpost answers only on the appliance site.
			if route.AuthMode == "identity" {
				return nil, errors.New("a hostname route cannot use identity authentication")
			}
			basic := state.Derived.SignIns[route.Service].Basic
			isBasic := basic != nil && basic.Route == route.Route
			if isBasic && (route.AuthMode != "upstream" || len(route.Exposure.Hostnames) != 1 || !strings.EqualFold(route.Exposure.Hostnames[0], basic.Host)) {
				return nil, fmt.Errorf("proxy-basic route %q of %q does not match its compiled hostname", route.Route, route.Service)
			}
			for _, hostname := range route.Exposure.Hostnames {
				if !inputrule.Hostname(hostname) {
					return nil, fmt.Errorf("invalid route hostname %q", hostname)
				}
				if strings.EqualFold(lanHost, hostname) {
					return nil, fmt.Errorf("route hostname %q collides with the appliance site", hostname)
				}
				locations = append(locations, routePlacement{route: route, runtime: service.Runtime.Type, hostname: hostname, path: route.Exposure.Path, doors: doors, basic: isBasic})
			}
		default:
			return nil, fmt.Errorf("unsupported route exposure type %q", route.Exposure.Type)
		}
	}
	slices.SortStableFunc(locations, compareCaddyPlacement)
	return locations, nil
}

func (policy Policy) Render(state State, lanHost string) (string, error) {
	locations, err := locateCaddyRoutes(state, lanHost)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# Generated by Managed Services V2 — do not edit\n\n(%s) {\n", pathSnippet)
	start := 0
	for start < len(locations) && locations[start].hostname == "" {
		if err := policy.writeRoute(&out, locations[start], "path_"+strconv.Itoa(start)); err != nil {
			return "", err
		}
		start++
	}
	out.WriteString("}\n")
	for i := start; i < len(locations); {
		j := i + 1
		for j < len(locations) && strings.EqualFold(locations[i].hostname, locations[j].hostname) {
			j++
		}
		if err := policy.writeHostnameSite(&out, locations[i:j], i-start); err != nil {
			return "", err
		}
		i = j
	}
	if err := policy.writeScimSite(&out, state); err != nil {
		return "", err
	}
	return out.String(), nil
}

// writeScimSite leads the requests that Authentik sends to the accounts of an
// application to the target of a route of that application. It answers on the
// loopback address only, and the loopback guard admits no one but Authentik, so
// the interface of SCIM is not an address of the LAN. The application checks the
// token itself.
func (policy Policy) writeScimSite(out *strings.Builder, state State) error {
	var services []string
	for _, service := range slices.Sorted(maps.Keys(state.Derived.SignIns)) {
		if state.Derived.SignIns[service].Scim != nil && state.Services[service].Enabled {
			services = append(services, service)
		}
	}
	if len(services) == 0 {
		return nil
	}
	fmt.Fprintf(out, "\nhttp://127.0.0.1:%d {\n  bind 127.0.0.1\n  import %s\n  request_header -Remote-*\n  request_header -X-Authentik-*\n", appmodel.ScimDoor, siteSnippet)
	var tokens quoteTokens
	for _, service := range services {
		scim := state.Derived.SignIns[service].Scim
		index := slices.IndexFunc(state.Derived.Routes, func(route appmodel.Route) bool {
			return route.Service == service && route.Route == scim.Route
		})
		if !routerule.ValidID(service) || index < 0 {
			return fmt.Errorf("the SCIM route of %q is missing", service)
		}
		route := state.Derived.Routes[index]
		upstream, err := caddyRouteUpstream(route, state.Services[service].Runtime.Type)
		if err != nil {
			return err
		}
		if _, err := syspath.NewAbs(scim.Path); err != nil || scim.Path == "/" || strings.HasSuffix(scim.Path, "/") ||
			!nativerule.SafeCaddyWord(scim.Path) || strings.ContainsAny(scim.Path, "{}*?%$") {
			return fmt.Errorf("the SCIM path of %q is unsafe", service)
		}
		// Caddy matches the cleaned path, but the application gets the original
		// one, so a dot segment could lead out of the SCIM path.
		fmt.Fprintf(out, "  handle /%s/* {\n    route {\n      @dots vars_regexp {http.request.uri.path} (^|/)[.][.]?(/|$)|//\n      respond @dots 404\n      uri strip_prefix /%s\n      rewrite * %s\n      reverse_proxy %s",
			service, service, tokens.quote(scim.Path+"{uri}"), upstream)
		if route.Target.Type == "https" {
			out.WriteString(" {\n        transport http {\n          tls\n        }\n      }")
		}
		out.WriteString("\n    }\n  }\n")
	}
	out.WriteString("  handle {\n    respond 404\n  }\n}\n")
	return tokens.err
}
