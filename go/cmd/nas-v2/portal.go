package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

type compiledExposure struct {
	Type, Path       string
	Paths, Hostnames []string
}

type portalEffective struct {
	SchemaVersion int
	Services      map[string]struct {
		Enabled           bool
		Name, Description string
	}
	Derived struct {
		Routes []struct {
			Service, Route, AuthMode, RequiredCapability string
			Exposure                                     *compiledExposure
			Portal                                       struct {
				Visible                                 bool
				Title, Description, Category, Icon, URL string
				Order                                   json.Number
			}
		}
	}
}

type portalAccess struct {
	Mode   string   `json:"mode"`
	Allow  string   `json:"allow"`
	Groups []string `json:"groups"`
	Users  []string `json:"users"`
}

type portalEntry struct {
	ID          string       `json:"id"`
	Service     string       `json:"service"`
	Route       string       `json:"route"`
	Label       string       `json:"label"`
	Description string       `json:"description"`
	Category    string       `json:"category"`
	Icon        string       `json:"icon"`
	Order       json.Number  `json:"order"`
	URL         string       `json:"url"`
	Access      portalAccess `json:"access"`
	priority    *big.Int
}

type portalProjection struct {
	SchemaVersion int           `json:"schemaVersion"`
	Source        string        `json:"source"`
	Entries       []portalEntry `json:"entries"`
}

func localPortalPath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//")
}

func portalURL(exposure compiledExposure, explicit string) (string, error) {
	var address string
	switch {
	case localPortalPath(explicit):
		address = explicit
	case exposure.Type == "path" && len(exposure.Paths) > 0 && localPortalPath(exposure.Paths[0]):
		address = exposure.Paths[0]
	case exposure.Type == "hostname" && len(exposure.Hostnames) > 0:
		path := cmp.Or(exposure.Path, "/")
		if strings.HasPrefix(path, "/") && exposure.Hostnames[0] != "" {
			address = "https://" + exposure.Hostnames[0] + path
		}
	}
	if address == "" {
		return "", errors.New("visible portal route has no safe URL")
	}
	if strings.ContainsRune(address, '\\') || strings.IndexFunc(address, func(r rune) bool {
		return r < 32 || r == 127
	}) >= 0 {
		return "", errors.New("portal link contains a backslash or control character")
	}
	return address, nil
}

func portalRouteAccess(mode, capability, adminGroup string) (portalAccess, error) {
	switch mode {
	case "identity":
		if capability != "" {
			return portalAccess{Mode: "groups", Allow: "groups", Groups: []string{capability, adminGroup}, Users: []string{}}, nil
		}
	case "public", "upstream":
		return portalAccess{Mode: mode, Allow: "any", Groups: []string{}, Users: []string{}}, nil
	}
	return portalAccess{}, errors.New("invalid compiled auth policy")
}

func portalOrder(order json.Number) (*big.Int, error) {
	if integer, ok := new(big.Int).SetString(order.String(), 10); ok {
		return integer, nil
	}
	value, err := order.Float64()
	if err == nil {
		integer, accuracy := big.NewFloat(value).Int(nil)
		if accuracy == big.Exact {
			return integer, nil
		}
	}
	return nil, errors.New("invalid portal order")
}

func projectPortal(state portalEffective, adminGroup string) (portalProjection, error) {
	if !routerule.AdminGroupOK(adminGroup) {
		return portalProjection{}, errInvalidAdminGroup
	}
	if state.SchemaVersion != 3 {
		return portalProjection{}, errors.New("effective state must use schema version 3")
	}
	if state.Services == nil {
		return portalProjection{}, errors.New("effective state is missing services")
	}
	if state.Derived.Routes == nil {
		return portalProjection{}, errors.New("effective state is missing compiled routes")
	}
	result := portalProjection{SchemaVersion: 2, Source: "managed-services-v2", Entries: []portalEntry{}}
	for _, route := range state.Derived.Routes {
		service := state.Services[route.Service]
		if !service.Enabled || !route.Portal.Visible {
			continue
		}
		id := route.Service + "." + route.Route
		if route.Exposure == nil {
			return portalProjection{}, fmt.Errorf("visible route %s has invalid exposure", id)
		}
		address, err := portalURL(*route.Exposure, route.Portal.URL)
		if err != nil {
			return portalProjection{}, fmt.Errorf("route %s: %w", id, err)
		}
		access, err := portalRouteAccess(route.AuthMode, route.RequiredCapability, adminGroup)
		if err != nil {
			return portalProjection{}, fmt.Errorf("route %s: %w", id, err)
		}
		order := route.Portal.Order
		if order.String() == "" {
			order = json.Number("0")
		}
		priority, err := portalOrder(order)
		if err != nil {
			return portalProjection{}, fmt.Errorf("route %s: %w", id, err)
		}
		result.Entries = append( /*@ perm(1/2), @*/ result.Entries, portalEntry{
			ID: id, Service: route.Service, Route: route.Route,
			Label:       cmp.Or(route.Portal.Title, service.Name, route.Service),
			Description: cmp.Or(route.Portal.Description, service.Description),
			Category:    cmp.Or(route.Portal.Category, "Other"), Icon: cmp.Or(route.Portal.Icon, "box"),
			Order: order, URL: address, Access: access, priority: priority,
		})
	}
	slices.SortStableFunc(result.Entries, func(a, b portalEntry) int {
		return firstComparison(a.priority.Cmp(b.priority), cmp.Compare(a.Category, b.Category),
			cmp.Compare(a.Label, b.Label), cmp.Compare(a.ID, b.ID))
	})
	return result, nil
}

func runPortal(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("portal-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	adminGroup := flags.String("admin-group", environmentOr("NAS_IDENTITY_ADMIN_GROUP", "nas_admin"), "administrator group")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	var state /*@@@*/ portalEffective
	raw, err := io.ReadAll(io.LimitReader(input, maxEffectiveBytes+1))
	if err != nil || len(raw) > maxEffectiveBytes || json.Unmarshal(raw, &state) != nil {
		fmt.Fprintln(stderr, "invalid portal projection input")
		return 1
	}
	result, err := projectPortal(state, *adminGroup)
	if err == nil {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
