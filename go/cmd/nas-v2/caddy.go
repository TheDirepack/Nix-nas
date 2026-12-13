package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

const caddyPathSnippet = "nas_v2_managed_paths"

var caddyHostname = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var caddyHeaderName = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")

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
	return firstComparison(cmp.Compare(strings.ToLower(a.hostname), strings.ToLower(b.hostname)),
		cmp.Compare(caddyPathDepth(trimmedB), caddyPathDepth(trimmedA)),
		cmp.Compare(utf8.RuneCountInString(trimmedB), utf8.RuneCountInString(trimmedA)),
		cmp.Compare(a.path, b.path), cmp.Compare(a.route.Service, b.route.Service), cmp.Compare(a.route.Route, b.route.Route))
}

func caddyPathPatterns(path string) ([]string, error) {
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

func safeCaddyAddress(value string) bool {
	return value != "" && !strings.ContainsAny(value, "{}\"'#`\\") &&
		strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func caddyRouteUpstream(route caddyRoute) (string, error) {
	if route.OnDemandWake {
		if route.AuthMode == "upstream" {
			return "", fmt.Errorf("on-demand service %q uses upstream-native authentication; authorization must happen before native socket activation", route.Service)
		}
		name, err := activationRouteName(route.Service, route.Route)
		if err != nil {
			return "", err
		}
		return "unix/" + activationRoot + name + ".sock", nil
	}
	switch route.Target.Type {
	case "http", "https":
		host := route.Target.Host
		if !safeCaddyAddress(host) || strings.ContainsAny(host, "/@") || route.Target.Port < 1 || route.Target.Port > 65535 {
			return "", fmt.Errorf("unsafe upstream host or port for %q", route.Service)
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(route.Target.Port)), nil
	case "unix-http":
		socket, err := syspath.NewAbs(route.Target.Socket)
		if err == nil && safeCaddyAddress(socket.String()) {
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

func (policy caddyPolicy) writeIdentity(out *strings.Builder, placement caddyPlacement) error {
	route := placement.route
	capability, ok := strings.CutPrefix(route.RequiredCapability, "application."+route.Service+".")
	if !ok || !v2ServiceID.MatchString(capability) {
		return errors.New("identity route is missing its compiled required capability")
	}
	for _, header := range policy.identityHeaders {
		fmt.Fprintf(out, "      request_header -%s\n", header)
	}
	fmt.Fprintf(out, `      forward_auth %s {
        uri "/outpost.goauthentik.io/auth/caddy"
        header_up X-Original-URL {http.request.scheme}://{http.request.hostport}{http.request.orig_uri}
        header_up X-Forwarded-Proto {scheme}
        header_up X-Forwarded-Host {http.request.hostport}
        header_up X-Forwarded-Uri {uri}
        copy_headers X-Authentik-Username X-Authentik-Groups X-Authentik-Name X-Authentik-Email X-Authentik-Uid
      }
`, policy.upstream)
	missingIdentity := placement.matcher("missing_identity")
	missingCapability := placement.matcher("missing_capability")
	fmt.Fprintf(out, `      @%s not header X-Authentik-Username *
      respond @%s 403
      @%s {
        not header_regexp X-Authentik-Groups %q
      }
      respond @%s 403
      request_header Remote-User {http.request.header.X-Authentik-Username}
      request_header Remote-Groups {http.request.header.X-Authentik-Groups}
      request_header Remote-Name {http.request.header.X-Authentik-Name}
      request_header Remote-Email {http.request.header.X-Authentik-Email}
      request_header Remote-UID {http.request.header.X-Authentik-Uid}
`, missingIdentity, missingIdentity, missingCapability, caddyGroupsPattern(route.RequiredCapability, policy.adminGroup), missingCapability)
	return nil
}

func validateCaddyHeaders(values map[string]string) error {
	for _, name := range sortedStringKeys(values) {
		if !caddyHeaderName.MatchString(name) {
			return fmt.Errorf("unsafe HTTP header name %q", name)
		}
		if !v2request.SafeHeaderValue(values[name]) {
			return fmt.Errorf("HTTP header %s may contain only %s placeholders and no control characters", name, v2request.RequestPlaceholder+"*}")
		}
	}
	return nil
}

func (policy caddyPolicy) writeProxy(out *strings.Builder, route caddyRoute) error {
	proxy := route.Proxy
	if err := validateCaddyHeaders(proxy.RequestHeaders); err != nil {
		return err
	}
	if err := validateCaddyHeaders(proxy.ResponseHeaders); err != nil {
		return err
	}
	for _, name := range proxy.RemoveRequestHeaders {
		if !caddyHeaderName.MatchString(name) {
			return fmt.Errorf("unsafe HTTP header name %q", name)
		}
		fmt.Fprintf(out, "      request_header -%s\n", name)
	}
	for _, name := range sortedStringKeys(proxy.RequestHeaders) {
		if strings.ContainsRune("+-?", rune(name[0])) {
			return fmt.Errorf("unsafe Caddy request header name %q", name)
		}
		for _, trustedHeader := range policy.identityHeaders {
			if strings.EqualFold(name, trustedHeader) {
				return fmt.Errorf("static request header may not overwrite trusted identity header %s", name)
			}
		}
		fmt.Fprintf(out, "      request_header %s %q\n", name, proxy.RequestHeaders[name])
	}
	if len(proxy.TrustedIdentityHeaders) != 0 && route.AuthMode != "identity" {
		return errors.New("trustedIdentityHeaders requires identity route authentication")
	}
	for _, name := range proxy.TrustedIdentityHeaders {
		if !slices.Contains(policy.identityHeaders, name) {
			return fmt.Errorf("unsupported trusted identity header %q", name)
		}
	}
	if proxy.StripPrefix != "" {
		if !v2request.SafeDirectiveValue(proxy.StripPrefix) || strings.ContainsAny(proxy.StripPrefix, "{}") {
			return errors.New("stripPrefix may not contain control characters or Caddy placeholders")
		}
		fmt.Fprintf(out, "      uri strip_prefix %q\n", proxy.StripPrefix)
	}
	upstream, err := caddyRouteUpstream(route)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "      reverse_proxy %s {\n", upstream)
	for _, name := range sortedStringKeys(proxy.ResponseHeaders) {
		fmt.Fprintf(out, "        header_down %s %q\n", name, proxy.ResponseHeaders[name])
	}
	if route.Target.Type == "https" {
		out.WriteString("        transport http {\n          tls\n        }\n")
	}
	out.WriteString("      }\n")
	return nil
}

func (policy caddyPolicy) writeRoute(out *strings.Builder, placement caddyPlacement, suffix string) error {
	patterns, err := caddyPathPatterns(placement.path)
	if err != nil {
		return err
	}
	matcher := placement.matcher(suffix)
	fmt.Fprintf(out, "  @%s path", matcher)
	for _, path := range patterns {
		fmt.Fprintf(out, " %q", path)
	}
	fmt.Fprintf(out, "\n  handle @%s {\n    route {\n", matcher)
	for _, header := range policy.identityHeaders {
		fmt.Fprintf(out, "      request_header -%s\n", header)
	}
	route := placement.route
	if err := validateCaddyHeaders(route.Proxy.RequireHeaders); err != nil {
		return err
	}
	for i, name := range sortedStringKeys(route.Proxy.RequireHeaders) {
		gate := placement.matcher("missing_required_" + strconv.Itoa(i))
		fmt.Fprintf(out, "      @%s {\n        not header %s %q\n      }\n      respond @%s 403\n",
			gate, name, route.Proxy.RequireHeaders[name], gate)
	}
	switch route.AuthMode {
	case "identity":
		if err := policy.writeIdentity(out, placement); err != nil {
			return err
		}
	case "public", "upstream":
	default:
		return fmt.Errorf("unknown V2 route auth mode %q", route.AuthMode)
	}
	if err := policy.writeProxy(out, route); err != nil {
		return err
	}
	out.WriteString("    }\n  }\n")
	return nil
}

func (policy caddyPolicy) writeHostnameSite(out *strings.Builder, placements []caddyPlacement, start int) error {
	fmt.Fprintf(out, "\nhttps://%s {\n  tls internal\n", placements[0].hostname)
	for _, line := range policy.probes {
		fmt.Fprintf(out, "  %s\n", line)
	}
	if slices.ContainsFunc(placements, func(p caddyPlacement) bool { return p.route.AuthMode == "identity" }) {
		fmt.Fprintf(out, `  @authentik_outpost path "/outpost.goauthentik.io/*"
  handle @authentik_outpost {
    reverse_proxy %s {
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-For {remote_host}
    }
  }
`, policy.upstream)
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
		if !v2ServiceID.MatchString(route.Service) || !v2ServiceID.MatchString(route.Route) {
			return nil, errors.New("invalid service or route identifier")
		}
		switch route.Exposure.Type {
		case "path":
			for _, path := range route.Exposure.Paths {
				locations = append( /*@ perm(1/2), @*/ locations, caddyPlacement{route: route, path: path})
			}
		case "hostname":
			for _, hostname := range route.Exposure.Hostnames {
				if !caddyHostname.MatchString(hostname) {
					return nil, fmt.Errorf("invalid route hostname %q", hostname)
				}
				if strings.EqualFold(lanHost, hostname) {
					return nil, fmt.Errorf("route hostname %q collides with the appliance site", hostname)
				}
				locations = append( /*@ perm(1/2), @*/ locations, caddyPlacement{route: route, hostname: hostname, path: route.Exposure.Path})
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
	var out /*@@@*/ strings.Builder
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
	policy /*@@@*/ := caddyPolicy{upstream: *upstream, adminGroup: *admin}
	if !caddyHostname.MatchString(*lanHost) || !safeCaddyAddress(*upstream) ||
		!strings.HasPrefix(*identityPath, "/") || !v2request.SafeDirectiveValue(*identityPath) {
		fmt.Fprintln(stderr, "invalid appliance hostname, Authentik upstream or Authentik path")
		return 2
	}
	err := readDescriptor(*identityRegistry, &policy.identityHeaders)
	if err == nil && (len(policy.identityHeaders) == 0 || slices.ContainsFunc(policy.identityHeaders, func(header string) bool {
		return !caddyHeaderName.MatchString(header)
	})) {
		err = errors.New("invalid trusted identity header registry")
	}
	if err == nil {
		var probes []byte
		probes, err = os.ReadFile(*probePolicy) // #nosec G304 G703 -- the caller supplies the packaged shared probe policy
		policy.probes = strings.Split(strings.TrimSuffix(string(probes), "\n"), "\n")
	}
	var state /*@@@*/ caddyEffective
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
