package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

const activationRoot = "/run/nas-control/activate/"

var activationOwnerUnit = regexp.MustCompile(`^[A-Za-z0-9_.@:-]+\.(service|target|socket)$`)

func activationRouteName(service, route string) (string, error) {
	if !v2ServiceID.MatchString(service) || !v2ServiceID.MatchString(route) {
		return "", errors.New("invalid activation service or route identifier")
	}
	name := service + "-" + route
	// Hash ambiguous pairs and paths beyond the Linux sockaddr_un limit.
	if strings.ContainsRune(service, '-') || strings.ContainsRune(route, '-') || len(activationRoot+name+".sock") > 107 {
		name = fmt.Sprintf("h_%x", sha256.Sum256([]byte(service+"\x00"+route)))
	}
	return name, nil
}

func activationBackend(route caddyRoute) (string, error) {
	switch route.Target.Type {
	case "http", "https":
		host := route.Target.Host
		if host == "" || !v2request.SafeDirectiveValue(host) || strings.ContainsAny(host, " {}") {
			return "", fmt.Errorf("unsafe on-demand upstream host %q", host)
		}
		if route.Target.Port < 1 || route.Target.Port > 65535 {
			return "", fmt.Errorf("invalid on-demand upstream port %d", route.Target.Port)
		}
		if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
			if len(host) <= 2 || host[0] != '[' || host[len(host)-1] != ']' {
				return "", fmt.Errorf("malformed on-demand upstream host %q", host)
			}
			host = host[1 : len(host)-1]
		}
		if strings.ContainsAny(host, "[]") {
			return "", fmt.Errorf("malformed on-demand upstream host %q", host)
		}
		if strings.ContainsRune(host, ':') {
			address, err := netip.ParseAddr(host)
			if err != nil || !address.Is6() {
				return "", fmt.Errorf("invalid on-demand upstream IPv6 host %q", host)
			}
		}
		// systemd-socket-proxyd splits at the last colon before calling getaddrinfo.
		return host + ":" + strconv.Itoa(route.Target.Port), nil
	case "unix-http":
		path, err := syspath.NewAbs(route.Target.Socket)
		if err != nil {
			return "", errors.New("on-demand Unix upstream socket must be an absolute safe path")
		}
		return path.String(), nil
	default:
		return "", fmt.Errorf("unsupported on-demand route target type %q", route.Target.Type)
	}
}

type activationUnits struct {
	SocketName string `json:"socketName"`
	Socket     string `json:"socket"`
	ProxyName  string `json:"proxyName"`
	Proxy      string `json:"proxy"`
}

type activationInput struct {
	Owner, Service string
	IdleSeconds    int
	HasReadiness   bool
	RouteIDs       map[string]json.RawMessage
	DerivedRoutes  []caddyRoute
}

func systemdExecQuote(value string) string {
	// Exec directives expand dollars even inside quotes.
	return systemdAttachmentQuote(strings.ReplaceAll(value, "$", "$$"))
}

func renderActivationRoute(input activationInput, proxyd string, route caddyRoute) (activationUnits, error) {
	var out activationUnits
	if route.AuthMode == "upstream" {
		return out, fmt.Errorf("on-demand service %q route %q uses upstream-native authentication; activation must be authorized before the backend starts", input.Service, route.Route)
	}
	name, err := activationRouteName(input.Service, route.Route)
	if err != nil {
		return out, err
	}
	backend, err := activationBackend(route)
	if err != nil {
		return out, err
	}
	out.SocketName = "nas-v2-activate-" + name + ".socket"
	out.ProxyName = "nas-v2-activate-" + name + ".service"
	// A listening socket would otherwise accept requests and start the owner's
	// dependencies while locked; it stops and gates like its owner.
	out.Socket = fmt.Sprintf(`[Unit]
Description=Managed Services V2 activation socket for %s.%s
PartOf=nas-protected-services.target
ConditionPathExists=/run/nas-secrets/ready

[Socket]
ListenStream=%s
SocketMode=0600
SocketUser=caddy
SocketGroup=caddy
RemoveOnStop=yes
Service=%s

[Install]
WantedBy=sockets.target
`, input.Service, route.Route, activationRoot+name+".sock", out.ProxyName)
	deps := input.Owner + " " + out.SocketName
	if input.HasReadiness {
		deps += " nas-v2-ready-" + input.Service + ".service"
	}
	out.Proxy = fmt.Sprintf(`[Unit]
Description=Managed Services V2 socket proxy for %s.%s
Requires=%s
After=%s
PartOf=%s

[Service]
Type=notify
ExecStart=%s --exit-idle-time=%ds %s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
`, input.Service, route.Route, deps, deps, out.SocketName, systemdExecQuote(proxyd), input.IdleSeconds, systemdExecQuote(backend))
	return out, nil
}

func projectActivation(input activationInput, systemctl string) ([]activationUnits, error) {
	if !activationOwnerUnit.MatchString(input.Owner) || strings.HasPrefix(input.Owner, "-") {
		return nil, fmt.Errorf("invalid activation owner unit %q", input.Owner)
	}
	if input.IdleSeconds < 1 {
		return nil, errors.New("on-demand idleSeconds must be positive")
	}
	binary, err := syspath.NewAbs(systemctl)
	if err != nil {
		return nil, fmt.Errorf("systemctl binary must be an absolute safe path: %w", err)
	}
	proxyd := filepath.Join(filepath.Dir(filepath.Dir(binary.String())), "lib/systemd/systemd-socket-proxyd")
	if len(input.RouteIDs) == 0 {
		return nil, fmt.Errorf("on-demand service %q requires at least one Caddy route for native activation", input.Service)
	}
	routes := map[string]caddyRoute{}
	for _, route := range input.DerivedRoutes {
		if route.Service != input.Service {
			continue
		}
		if _, present := routes[route.Route]; present {
			return nil, fmt.Errorf("compiled route %s.%s is duplicated", input.Service, route.Route)
		}
		routes[route.Route] = route
	}
	out := make([]activationUnits, 0, len(input.RouteIDs))
	for _, id := range sortedRawKeys(input.RouteIDs) {
		route, present := routes[id]
		if !present {
			return nil, fmt.Errorf("compiled route %s.%s is missing", input.Service, id)
		}
		entry, err := renderActivationRoute(input, proxyd, route)
		if err != nil {
			return nil, err
		}
		out = append( /*@ perm(1/2), @*/ out, entry)
	}
	return out, nil
}

func runActivationProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("activation-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	systemctl := flags.String("systemctl", "", "pinned systemctl executable")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxEffectiveBytes+1))
	if err == nil && len(raw) > maxEffectiveBytes {
		err = errors.New("activation input exceeds its size limit")
	}
	var state /*@@@*/ activationInput
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	if err == nil {
		var units []activationUnits
		units, err = projectActivation(state, *systemctl)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(units)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func sortedRawKeys(values map[string]json.RawMessage) []string {
	var keys []string
	for key := range values {
		keys = append( /*@ perm(1/2), @*/ keys, key)
	}
	slices.Sort(keys)
	return keys
}
