package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2policy"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

// identityStreamLimit closes a WebSocket after this time. Caddy checks access
// only when the stream opens, so this bounds how long a revoked user keeps one.
const identityStreamLimit = "8h"

const caddyPathSnippet = "nas_v2_managed_paths"

// The administrator group names one access-control group entry: an empty value
// would match users without groups and a "|" would span two entries. Every
// projection that admits a group entry shares this refusal, CLI and managed
// apply alike.
var errInvalidAdminGroup = errors.New(`invalid administrator group: it must be one nonempty group name without "|"`)

type caddyEffective struct {
	Services map[string]struct{ Enabled bool }
	Derived  struct{ Routes []caddyRoute }
}

type caddyRoute struct {
	Service, Route, AuthMode, RequiredCapability string
	OnDemandWake                                 bool
	Exposure                                     compiledExposure
	Target                                       struct {
		Type, Host, Socket string
		Port               int
	}
	Proxy struct {
		StripPrefix                                     string
		RequestHeaders, ResponseHeaders, RequireHeaders map[string]string
		RemoveRequestHeaders, TrustedIdentityHeaders    []string
	}
}

type caddyPolicy struct {
	identityHeaders []string
	probes          []string
	upstream        string
	adminGroup      string
}

type caddyPlacement struct {
	route          caddyRoute
	hostname, path string
}

func (p caddyPlacement) matcher(suffix string) string {
	base := fmt.Sprintf("v2_%s_%s_%s", p.route.Service, p.route.Route, suffix)
	return strings.ReplaceAll(base, "-", "_")
}

func caddyPathDepth(path string) int {
	if path == "" {
		return 0
	}
	return strings.Count(path, "/") + 1
}

func compareCaddyPlacement(a, b caddyPlacement) int {
	trimmedA := strings.Trim(a.path, "/")
	trimmedB := strings.Trim(b.path, "/")
	// More specific paths must run first to keep parent routes from shadowing them.
	return cmp.Or(cmp.Compare(strings.ToLower(a.hostname), strings.ToLower(b.hostname)),
		cmp.Compare(caddyPathDepth(trimmedB), caddyPathDepth(trimmedA)),
		cmp.Compare(utf8.RuneCountInString(trimmedB), utf8.RuneCountInString(trimmedA)),
		cmp.Compare(a.path, b.path), cmp.Compare(a.route.Service, b.route.Service), cmp.Compare(a.route.Route, b.route.Route))
}

// cockpitOwner reports whether the route is the platform Cockpit route, the only
// one that may sit at the Cockpit prefix.
func cockpitOwner(route caddyRoute) bool {
	return route.Service == "cockpit" && route.Target.Type == "unix-http" &&
		v2policy.Beneath("/run/nas-cockpit-sso", filepath.Clean(route.Target.Socket))
}

func caddyPathPatterns(path string, cockpit bool) ([]string, error) {
	if err := v2spec.CheckRoutePath(path, cockpit); err != nil {
		return nil, fmt.Errorf("unsafe route path %q: %w", path, err)
	}
	if !strings.HasPrefix(path, "/") || !v2request.SafeDirectiveValue(path) || strings.ContainsAny(path, "{}*") {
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

// caddyTokens quotes values for a Caddyfile and keeps the first refusal.
type caddyTokens struct{ err error }

func (tokens *caddyTokens) quote(value string) string {
	token, ok := v2request.QuoteCaddy(value)
	if !ok && tokens.err == nil {
		tokens.err = fmt.Errorf("Caddy value %q contains both a backslash and a backquote", value)
	}
	return string(token)
}

func caddyRouteUpstream(route caddyRoute) (string, error) {
	if route.OnDemandWake {
		name, err := activationRouteName(route.Service, route.Route)
		if err != nil {
			return "", err
		}
		return "unix/" + activationRoot + name + ".sock", nil
	}
	switch route.Target.Type {
	case "http", "https":
		host := route.Target.Host
		if !v2request.SafeCaddyWord(host) || strings.ContainsAny(host, "/@") || route.Target.Port < 1 || route.Target.Port > 65535 {
			return "", fmt.Errorf("unsafe upstream host or port for %q", route.Service)
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(route.Target.Port)), nil
	case "unix-http":
		socket, err := syspath.NewAbs(route.Target.Socket)
		if err == nil && v2request.SafeCaddyWord(socket.String()) {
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
		if !v2request.SafeHeaderName(name) {
			return fmt.Errorf("unsafe HTTP header name %q", name)
		}
		if !v2request.SafeHeaderValue(values[name]) {
			return fmt.Errorf("HTTP header %s may contain only %s placeholders and no control characters", name, v2request.RequestPlaceholder+"*}")
		}
	}
	return nil
}

func (policy caddyPolicy) stripIdentity(out *strings.Builder) {
	for _, header := range policy.identityHeaders {
		fmt.Fprintf(out, "      request_header -%s\n", header)
	}
	// CGI and WSGI backends read Remote_User as Remote-User.
	out.WriteString("      request_header -Remote_*\n      request_header -X_Authentik_*\n")
}

func (policy caddyPolicy) forwardAuth(out *strings.Builder) {
	fmt.Fprintf(out, `      forward_auth %s {
        uri "/outpost.goauthentik.io/auth/caddy"
        header_up X-Original-URL {http.request.scheme}://{http.request.hostport}{http.request.orig_uri}
        header_up X-Forwarded-Proto {scheme}
        header_up X-Forwarded-Host {http.request.hostport}
        header_up X-Forwarded-Uri {uri}
        copy_headers X-Authentik-Username X-Authentik-Groups X-Authentik-Name X-Authentik-Email X-Authentik-Uid
      }
`, policy.upstream)
}

func routeFaultError(route caddyRoute, fault routerule.Fault, static, trusted []string, at int) error {
	switch fault {
	case routerule.FaultNone:
		return nil
	case routerule.FaultAuthMode:
		return fmt.Errorf("unknown V2 route auth mode %q", route.AuthMode)
	case routerule.FaultStaticLead:
		return fmt.Errorf("unsafe Caddy request header name %q", static[at])
	case routerule.FaultStaticIdentity:
		return fmt.Errorf("static request header may not overwrite trusted identity header %s", static[at])
	case routerule.FaultTrustedAuth:
		return errors.New("trustedIdentityHeaders requires identity route authentication")
	case routerule.FaultTrustedUnknown:
		return fmt.Errorf("unsupported trusted identity header %q", trusted[at])
	case routerule.FaultOnDemandUpstream:
		return fmt.Errorf("on-demand service %q uses upstream-native authentication; authorization must happen before native socket activation", route.Service)
	}
	return nil
}

func (policy caddyPolicy) writeRoute(out *strings.Builder, placement caddyPlacement, suffix string) error {
	patterns, err := caddyPathPatterns(placement.path, cockpitOwner(placement.route))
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
		if !v2request.SafeHeaderName(name) {
			return fmt.Errorf("unsafe HTTP header name %q", name)
		}
	}
	required, static := slices.Sorted(maps.Keys(proxy.RequireHeaders)), slices.Sorted(maps.Keys(proxy.RequestHeaders))
	shape, fault, at := routerule.Admit(route.AuthMode, route.OnDemandWake, static, proxy.TrustedIdentityHeaders,
		policy.identityHeaders, len(required), len(proxy.RemoveRequestHeaders), proxy.StripPrefix != "")
	if fault != routerule.FaultNone {
		return routeFaultError(route, fault, static, proxy.TrustedIdentityHeaders, at)
	}
	if shape.Auth == routerule.Identity {
		if _, ok := routerule.OwnCapability(route.RequiredCapability, route.Service); !ok {
			return errors.New("identity route is missing its compiled required capability")
		}
	}
	if proxy.StripPrefix != "" && (!v2request.SafeDirectiveValue(proxy.StripPrefix) || strings.ContainsAny(proxy.StripPrefix, "{}")) {
		return errors.New("stripPrefix may not contain control characters or Caddy placeholders")
	}
	upstream, err := caddyRouteUpstream(route)
	if err != nil {
		return err
	}
	var tokens caddyTokens
	matcher := placement.matcher(suffix)
	fmt.Fprintf(out, "  @%s path", matcher)
	for _, path := range patterns {
		fmt.Fprintf(out, " %s", tokens.quote(path))
	}
	fmt.Fprintf(out, "\n  handle @%s {\n    route {\n", matcher)
	missingIdentity := placement.matcher("missing_identity")
	missingCapability := placement.matcher("missing_capability")
	for k := 0; k < routerule.Len(shape); k++ {
		step := routerule.At(shape, k)
		switch step.Kind {
		case routerule.StripIdentity:
			policy.stripIdentity(out)
		case routerule.RequireHeader:
			gate := placement.matcher("missing_required_" + strconv.Itoa(step.Index))
			fmt.Fprintf(out, "      @%s {\n        not header %s %s\n      }\n      respond @%s 403\n",
				gate, required[step.Index], tokens.quote(proxy.RequireHeaders[required[step.Index]]), gate)
		case routerule.ForwardAuth:
			policy.forwardAuth(out)
		case routerule.DenyWithoutIdentity:
			fmt.Fprintf(out, "      @%s not header X-Authentik-Username *\n      respond @%s 403\n", missingIdentity, missingIdentity)
		case routerule.DenyWithoutCapability:
			fmt.Fprintf(out, "      @%s {\n        not header_regexp X-Authentik-Groups %s\n      }\n      respond @%s 403\n",
				missingCapability, tokens.quote(caddyGroupsPattern(route.RequiredCapability, policy.adminGroup)), missingCapability)
		case routerule.SetRemoteHeaders:
			out.WriteString(`      request_header Remote-User {http.request.header.X-Authentik-Username}
      request_header Remote-Groups {http.request.header.X-Authentik-Groups}
      request_header Remote-Name {http.request.header.X-Authentik-Name}
      request_header Remote-Email {http.request.header.X-Authentik-Email}
      request_header Remote-UID {http.request.header.X-Authentik-Uid}
`)
		case routerule.RemoveHeader:
			fmt.Fprintf(out, "      request_header -%s\n", proxy.RemoveRequestHeaders[step.Index])
		case routerule.StaticHeader:
			fmt.Fprintf(out, "      request_header %s %s\n", static[step.Index], tokens.quote(proxy.RequestHeaders[static[step.Index]]))
		case routerule.StripPrefix:
			fmt.Fprintf(out, "      uri strip_prefix %s\n", tokens.quote(proxy.StripPrefix))
		case routerule.Proxy:
			fmt.Fprintf(out, "      reverse_proxy %s {\n", upstream)
			for _, name := range slices.Sorted(maps.Keys(proxy.ResponseHeaders)) {
				fmt.Fprintf(out, "        header_down %s %s\n", name, tokens.quote(proxy.ResponseHeaders[name]))
			}
			if route.AuthMode == "identity" {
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

func (policy caddyPolicy) writeHostnameSite(out *strings.Builder, placements []caddyPlacement, start int) error {
	fmt.Fprintf(out, "\nhttps://%s {\n  tls internal\n", placements[0].hostname)
	for _, line := range policy.probes {
		fmt.Fprintf(out, "  %s\n", line)
	}
	for _, placement := range placements {
		if placement.route.AuthMode != "identity" {
			continue
		}
		fmt.Fprintf(out, `  @authentik_outpost path "/outpost.goauthentik.io/*"
  handle @authentik_outpost {
    reverse_proxy %s {
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-For {remote_host}
    }
  }
`, policy.upstream)
		break
	}
	for i, placement := range placements {
		if err := policy.writeRoute(out, placement, "hostpath_"+strconv.Itoa(start+i)); err != nil {
			return err
		}
	}
	out.WriteString("}\n")
	return nil
}

func locateCaddyRoutes(state caddyEffective, lanHost string) ([]caddyPlacement, error) {
	if state.Services == nil || state.Derived.Routes == nil {
		return nil, errors.New("effective V2 document is missing compiled routes")
	}
	var locations []caddyPlacement
	for _, route := range state.Derived.Routes {
		if !state.Services[route.Service].Enabled {
			continue
		}
		if !routerule.ValidID(route.Service) || !routerule.ValidID(route.Route) {
			return nil, errors.New("invalid service or route identifier")
		}
		switch route.Exposure.Type {
		case "path":
			for _, path := range route.Exposure.Paths {
				locations = append(locations, caddyPlacement{route: route, path: path})
			}
		case "hostname":
			for _, hostname := range route.Exposure.Hostnames {
				if !inputrule.Hostname(hostname) {
					return nil, fmt.Errorf("invalid route hostname %q", hostname)
				}
				if strings.EqualFold(lanHost, hostname) {
					return nil, fmt.Errorf("route hostname %q collides with the appliance site", hostname)
				}
				locations = append(locations, caddyPlacement{route: route, hostname: hostname, path: route.Exposure.Path})
			}
		default:
			return nil, fmt.Errorf("unsupported route exposure type %q", route.Exposure.Type)
		}
	}
	slices.SortStableFunc(locations, compareCaddyPlacement)
	return locations, nil
}

func (policy caddyPolicy) render(state caddyEffective, lanHost string) (string, error) {
	locations, err := locateCaddyRoutes(state, lanHost)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# Generated by Managed Services V2 — do not edit\n\n(%s) {\n", caddyPathSnippet)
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
	return out.String(), nil
}

func runCaddyProject(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("caddy-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	upstream := flags.String("authentik-upstream", "127.0.0.1:1022", "Authentik outpost address")
	identityPath := flags.String("authentik-path", "/identity/", "Authentik path")
	admin := flags.String("admin-group", environmentOr("NAS_IDENTITY_ADMIN_GROUP", "nas_admin"), "administrator group")
	lanHost := flags.String("lan-host", "nas.local", "appliance hostname")
	identityRegistry := flags.String("identity-headers", "", "trusted identity header registry")
	probePolicy := flags.String("probe-policy", "", "shared Caddy request probe policy")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	policy := caddyPolicy{upstream: *upstream, adminGroup: *admin}
	if !routerule.AdminGroupOK(*admin) {
		fmt.Fprintln(stderr, errInvalidAdminGroup)
		return 2
	}
	if !inputrule.Hostname(*lanHost) || !v2request.SafeCaddyWord(*upstream) ||
		!strings.HasPrefix(*identityPath, "/") || !v2request.SafeDirectiveValue(*identityPath) {
		fmt.Fprintln(stderr, "invalid appliance hostname, Authentik upstream or Authentik path")
		return 2
	}
	err := readDescriptor(*identityRegistry, &policy.identityHeaders)
	if err == nil && (!routerule.Covers(policy.identityHeaders) || slices.ContainsFunc(policy.identityHeaders, func(header string) bool {
		return !v2request.SafeHeaderName(header)
	})) {
		err = errors.New("invalid trusted identity header registry")
	}
	if err == nil {
		var probes []byte
		probes, err = os.ReadFile(*probePolicy) // #nosec G304 G703 -- the caller supplies the packaged shared probe policy
		policy.probes = strings.Split(strings.TrimSuffix(string(probes), "\n"), "\n")
	}
	var state caddyEffective
	if err == nil {
		raw, readErr := io.ReadAll(io.LimitReader(input, maxEffectiveBytes+1))
		if readErr != nil || len(raw) > maxEffectiveBytes || json.Unmarshal(raw, &state) != nil {
			err = errors.New("invalid Caddy projection input")
		}
	}
	if err == nil {
		var output string
		output, err = policy.render(state, *lanHost)
		if err == nil {
			_, err = io.WriteString(stdout, output)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
