// Package systemd renders the native units and drop-ins of the applications.
package systemd

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

func activationBackend(route appmodel.Route) (string, error) {
	switch route.Target.Type {
	case "http", "https":
		host := route.Target.Host
		if host == "" || !nativerule.SafeDirectiveValue(host) || strings.ContainsAny(host, " {}") {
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

type ActivationUnits struct {
	SocketName string `json:"socketName"`
	Socket     string `json:"socket"`
	ProxyName  string `json:"proxyName"`
	Proxy      string `json:"proxy"`
}

type ActivationInput struct {
	Owner, Service string
	IdleSeconds    int
	HasReadiness   bool
	RouteIDs       map[string]json.RawMessage
	DerivedRoutes  []appmodel.Route
}

func renderActivationRoute(input ActivationInput, proxyd string, route appmodel.Route) (ActivationUnits, error) {
	var out ActivationUnits
	if route.AuthMode == "upstream" {
		return out, fmt.Errorf("on-demand service %q route %q uses upstream-native authentication; activation must be authorized before the backend starts", input.Service, route.Route)
	}
	name, err := appmodel.ActivationName(input.Service, route.Route)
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
`, input.Service, route.Route, appmodel.ActivationRoot+name+".sock", out.ProxyName)
	deps := input.Owner + " " + out.SocketName
	if input.HasReadiness {
		deps += " " + appmodel.ReadinessUnit(input.Service)
	}
	out.Proxy = fmt.Sprintf(`[Unit]
Description=Managed Services V2 socket proxy for %s.%s
Requires=%s
After=%s
PartOf=%s

[Service]
Type=notify
User=caddy
Group=caddy
ExecStart=%s --exit-idle-time=%ds %s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
`, input.Service, route.Route, deps, deps, out.SocketName, unittext.QuoteExec(proxyd), input.IdleSeconds, unittext.QuoteExec(backend))
	return out, nil
}

func ProjectActivation(input ActivationInput, systemctl string) ([]ActivationUnits, error) {
	if !inputrule.Unit(input.Owner, ".service", ".target", ".socket") {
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
	routes := map[string]appmodel.Route{}
	for _, route := range input.DerivedRoutes {
		if route.Service != input.Service {
			continue
		}
		if _, present := routes[route.Route]; present {
			return nil, fmt.Errorf("compiled route %s.%s is duplicated", input.Service, route.Route)
		}
		routes[route.Route] = route
	}
	out := make([]ActivationUnits, 0, len(input.RouteIDs))
	for _, id := range slices.Sorted(maps.Keys(input.RouteIDs)) {
		route, present := routes[id]
		if !present {
			return nil, fmt.Errorf("compiled route %s.%s is missing", input.Service, id)
		}
		entry, err := renderActivationRoute(input, proxyd, route)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, nil
}
