package caddy

import (
	"regexp"
	"slices"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func TestCaddyGroupsPatternMatchesWholeEntriesOnly(t *testing.T) {
	pattern := regexp.MustCompile(caddyGroupsPattern("application.vm-oci-probe.access", "nas_admin"))
	for groups, want := range map[string]bool{
		"nas_user":                                  false,
		"application.vm-oci-probe.access":           true,
		"nas_user|application.vm-oci-probe.access":  true,
		"application.vm-oci-probe.access|nas_user":  true,
		"application.vm-oci-probe.access-extra":     false,
		"applicationXvm-oci-probe.access":           false,
		"nas_user,application.vm-oci-probe.access":  false,
		"nas_user, application.vm-oci-probe.access": false,
		"x, nas_admin":                              false,
		"x|nas_admin":                               true,
		"nas_admin":                                 true,
		"nas_admins":                                false,
	} {
		if got := pattern.MatchString(groups); got != want {
			t.Errorf("%q: matched %v, want %v", groups, got, want)
		}
	}
}

func TestCaddyGroupsPatternAgreesWithTheVerifiedGrant(t *testing.T) {
	const capability, admin = "application.demo.access", "nas_admin"
	pattern := regexp.MustCompile(caddyGroupsPattern(capability, admin))
	tokens := []string{"x", capability, admin, "nas_admin_evil", capability + "-x", "|", ",", " ", "", "\n", "NAS_ADMIN"}
	groups := []string{""}
	for i := 0; i < len(groups) && len(groups) < 40000; i++ {
		for _, token := range tokens {
			groups = append(groups, groups[i]+token)
		}
	}
	for _, value := range append(groups, "x|nas_admin_evil", "nas_admin, x", "a||b", "|", "x|") {
		if got, want := pattern.MatchString(value), routerule.GroupsGrant(value, capability, admin); got != want {
			t.Fatalf("%q: regexp %v, verified grant %v", value, got, want)
		}
	}
}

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
