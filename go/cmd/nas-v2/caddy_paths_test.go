package main

import (
	"slices"
	"testing"
)

func TestCaddyPathPatternsReenforceRoutePolicy(t *testing.T) {
	for _, path := range []string{
		"/%6Futpost.goauthentik.io", "/OUTPOST.goauthentik.io/x", "/outpost.goauthentik.io",
		"/cockpit", "/Cockpit/x", "/%63ockpit", "/cockpit/",
		"/a/../cockpit", "/a/%2e%2e/b", "/%zz", "/a%20b", "/a%7Bb", "relative",
	} {
		if patterns, err := caddyPathPatterns(path, false); err == nil {
			t.Errorf("%q rendered %v", path, patterns)
		}
	}
	patterns, err := caddyPathPatterns("/cockpit", true)
	if err != nil || !slices.Equal(patterns, []string{"/cockpit", "/cockpit/*"}) {
		t.Fatalf("owner at its prefix = %v, %v", patterns, err)
	}
	if _, err := caddyPathPatterns("/outpost.goauthentik.io", true); err == nil {
		t.Error("the Cockpit owner reached the outpost prefix")
	}
}

func TestCockpitOwner(t *testing.T) {
	var route caddyRoute
	route.Service, route.Target.Type, route.Target.Socket = "cockpit", "unix-http", "/run/nas-cockpit-sso/ws.sock"
	if !cockpitOwner(route) {
		t.Error("platform Cockpit route is not the owner")
	}
	for _, mutate := range []func(*caddyRoute){
		func(r *caddyRoute) { r.Service = "other" },
		func(r *caddyRoute) { r.Target.Type = "http" },
		func(r *caddyRoute) { r.Target.Socket = "/run/nas-cockpit-sso/../x.sock" },
		func(r *caddyRoute) { r.Target.Socket = "/run/other/ws.sock" },
	} {
		other := route
		mutate(&other)
		if cockpitOwner(other) {
			t.Errorf("%+v is treated as the owner", other)
		}
	}
}
