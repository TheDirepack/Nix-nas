package caddy

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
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
	for _, path := range []string{"/", "/cockpit", "/Cockpit/x", "/%63ockpit", "/cockpit/", "/notifications"} {
		if patterns, err := caddyPathPatterns(path, true); err == nil {
			t.Errorf("%q rendered %v on the main site", path, patterns)
		}
	}
	patterns, err := caddyPathPatterns("/notifications", false)
	if err != nil || !slices.Equal(patterns, []string{"/notifications", "/notifications/*"}) {
		t.Fatalf("path of another hostname = %v, %v", patterns, err)
	}
}

func TestScimSiteAnswersOnLoopbackForTheRouteThatTheDocumentNames(t *testing.T) {
	state := func(path, route string) State {
		var state State
		state.Services = map[string]serviceState{"demo": {Enabled: true}}
		state.Derived.Routes = []appmodel.Route{{Service: "demo", Route: "web", AuthMode: "identity", RequiredCapability: "application.demo.access"}}
		state.Derived.Routes[0].Target.Type, state.Derived.Routes[0].Target.Host, state.Derived.Routes[0].Target.Port = "http", "127.0.0.1", 8080
		state.Derived.Routes[0].Exposure = appmodel.Exposure{Type: "path", Paths: []string{"/demo"}}
		state.Derived.SignIns = map[string]struct {
			Scim  *appmodel.SignInScim
			Basic *appmodel.SignInBasic
		}{"demo": {Scim: &appmodel.SignInScim{Route: route, Path: path}}}
		return state
	}
	text, err := (Policy{}).Render(state("/scim/v2", "web"), "nas.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"http://127.0.0.1:1017 {\n  bind 127.0.0.1\n", "handle /demo/* {", "rewrite * \"/scim/v2{uri}\"", "reverse_proxy 127.0.0.1:8080\n", "  handle {\n    respond 404\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the site lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "forward_auth") && strings.Contains(text[strings.Index(text, "http://127.0.0.1:1017"):], "forward_auth") {
		t.Error("the door of SCIM asks Authentik for a session")
	}
	for name, bad := range map[string]State{
		"another route":  state("/scim/v2", "other"),
		"a slash":        state("/scim/v2/", "web"),
		"a placeholder":  state("/scim/{v2}", "web"),
		"a query":        state("/scim?x", "web"),
		"the whole root": state("/", "web"),
	} {
		if _, err := (Policy{}).Render(bad, "nas.example.test"); err == nil {
			t.Errorf("%s: the door of SCIM is rendered", name)
		}
	}
}

func TestProxyBasicSiteForwardsAuthAndEnforcesBasicHeader(t *testing.T) {
	var state State
	state.Services = map[string]serviceState{"demo": {Enabled: true}}
	state.Derived.Routes = []appmodel.Route{{
		Service: "demo", Route: "web", AuthMode: "upstream",
		Networks: []string{appmodel.LAN},
		Exposure: appmodel.Exposure{Type: "hostname", Hostnames: []string{"basic.example.test"}, Path: "/"},
	}}
	state.Derived.Routes[0].Target.Type, state.Derived.Routes[0].Target.Host, state.Derived.Routes[0].Target.Port = "http", "127.0.0.1", 8080
	state.Derived.SignIns = map[string]struct {
		Scim  *appmodel.SignInScim
		Basic *appmodel.SignInBasic
	}{"demo": {Basic: &appmodel.SignInBasic{Route: "web", Host: "basic.example.test"}}}
	policy := Policy{IdentityHeaders: routerule.RequiredHeaders(), Upstream: "127.0.0.1:1022"}
	text, err := policy.Render(state, "nas.example.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"https://basic.example.test {",
		"@authentikOutpost path /outpost.goauthentik.io/*",
		"reverse_proxy 127.0.0.1:1019 {",
		"request_header -Authorization",
		"forward_auth 127.0.0.1:1019 {",
		"copy_headers X-Authentik-Username X-Authentik-Groups X-Authentik-Name X-Authentik-Email X-Authentik-Uid Authorization",
		"application[.]demo[.]access",
		`not header_regexp Authorization "^Basic[[:space:]]+[A-Za-z0-9+/]+=*$"`,
		"import nas_strip_session",
		"stream_timeout 8h",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("proxy-basic site lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "request_header Remote-User") {
		t.Errorf("proxy-basic route should not copy Remote-User headers:\n%s", text)
	}
	// Static Authorization header on proxy-basic must fail closed.
	state.Derived.Routes[0].Proxy.RequestHeaders = map[string]string{"Authorization": "Basic Zm9v"}
	if _, err := policy.Render(state, "nas.example.test"); err == nil {
		t.Error("proxy-basic route accepted a static Authorization header")
	}
}
