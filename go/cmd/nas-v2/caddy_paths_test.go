package main

import (
	"slices"
	"testing"
)

func TestCaddyPathPatternsReenforceRoutePolicy(t *testing.T) {
	for _, path := range []string{
		"/%6Futpost.goauthentik.io", "/OUTPOST.goauthentik.io/x", "/outpost.goauthentik.io",
		"/a/../cockpit", "/a/%2e%2e/b", "/%zz", "/a%20b", "/a%7Bb", "relative",
	} {
		for _, mainSite := range []bool{true, false} {
			if patterns, err := caddyPathPatterns(path, mainSite); err == nil {
				t.Errorf("%q rendered %v", path, patterns)
			}
		}
	}
	for _, path := range []string{"/", "/cockpit", "/Cockpit/x", "/%63ockpit", "/cockpit/", "/metrics"} {
		if patterns, err := caddyPathPatterns(path, true); err == nil {
			t.Errorf("%q rendered %v on the main site", path, patterns)
		}
	}
	patterns, err := caddyPathPatterns("/metrics", false)
	if err != nil || !slices.Equal(patterns, []string{"/metrics", "/metrics/*"}) {
		t.Fatalf("path of another hostname = %v, %v", patterns, err)
	}
}
