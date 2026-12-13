package main

import (
	"strings"
	"testing"
)

func TestActivationBackendSocketProxydContract(t *testing.T) {
	for host, expected := range map[string]string{
		"127.0.0.1": "127.0.0.1:8080",
		"localhost": "localhost:8080",
		"::1":       "::1:8080",
		"[::1]":     "::1:8080",
	} {
		var route caddyRoute
		route.Target.Type, route.Target.Host, route.Target.Port = "http", host, 8080
		got, err := activationBackend(route)
		if err != nil || got != expected {
			t.Errorf("backend for %q = %q, %v, want %q", host, got, err, expected)
		}
	}
	for _, host := range []string{"[::1", "::1]", "[]", "[::1]:8080", "[::::]"} {
		var route caddyRoute
		route.Target.Type, route.Target.Host, route.Target.Port = "http", host, 8080
		if _, err := activationBackend(route); err == nil {
			t.Errorf("accepted malformed host %q", host)
		}
	}
}

func TestActivationRouteNameKeepsDistinctSocketPathsWithinKernelLimit(t *testing.T) {
	seen := map[string]bool{}
	for _, pair := range [][2]string{{"a", "b-c"}, {"a-b", "c"}, {strings.Repeat("a", 64), strings.Repeat("b", 64)}} {
		name, err := activationRouteName(pair[0], pair[1])
		path := activationRoot + name + ".sock"
		if err != nil || len(path) > 107 || seen[path] {
			t.Fatalf("unexpected activation path for %q: %q, %v", pair, path, err)
		}
		seen[path] = true
	}
}
