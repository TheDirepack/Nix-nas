package routerule

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

var registry = []string{"Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email", "Remote-UID",
	"X-Authentik-Username", "X-Authentik-Groups", "X-Authentik-Name", "X-Authentik-Email", "X-Authentik-Uid", "X-Authentik-Jwt"}

func TestParseAuthIsTotalAndClosed(t *testing.T) {
	for mode, want := range map[string]Auth{"identity": Identity, "public": Public, "upstream": Upstream, "proxy-basic": ProxyBasic} {
		if got, ok := ParseAuth(mode); !ok || got != want {
			t.Errorf("ParseAuth(%q) = %v, %v", mode, got, ok)
		}
	}
	for _, mode := range []string{"", "Identity", "PUBLIC", "identity ", "none", "upstream\n", "public|identity"} {
		if _, ok := ParseAuth(mode); ok {
			t.Errorf("ParseAuth(%q) accepted", mode)
		}
	}
}

func TestPlanOrdersEveryRoute(t *testing.T) {
	for _, auth := range []Auth{Identity, Public, Upstream, ProxyBasic} {
		for require := range 3 {
			for remove := range 3 {
				for static := range 3 {
					for _, prefix := range []bool{false, true} {
						shape := Shape{auth, require, remove, static, prefix}
						plan := make([]Step, Len(shape))
						for k := range plan {
							plan[k] = At(shape, k)
						}
						if len(plan) != Len(shape) || plan[0].Kind != StripIdentity || plan[len(plan)-1].Kind != Proxy {
							t.Fatalf("%+v: plan %v", shape, plan)
						}
						position := map[Kind][]int{}
						for k, step := range plan {
							position[step.Kind] = append(position[step.Kind], k)
						}
						if len(position[Proxy]) != 1 || len(position[RequireHeader]) != require ||
							len(position[RemoveHeader]) != remove || len(position[StaticHeader]) != static {
							t.Fatalf("%+v: counts %v", shape, position)
						}
						gated := auth == Identity || auth == ProxyBasic
						if session := position[StripSession]; len(session) != 1 || session[0] >= position[Proxy][0] ||
							gated && session[0] <= position[ForwardAuth][0] {
							t.Fatalf("%+v: the session is dropped at %v in %v", shape, session, plan)
						}
						if !gated {
							for _, kind := range []Kind{ForwardAuth, DenyWithoutIdentity, DenyWithoutCapability, SetRemoteHeaders, DenyWithoutBasicAuth} {
								if len(position[kind]) != 0 || !slices.Equal(position[StripIdentity], []int{0}) {
									t.Fatalf("%+v: identity step %d outside a gated route: %v", shape, kind, plan)
								}
							}
							continue
						}
						lastGate := SetRemoteHeaders
						absentGate := DenyWithoutBasicAuth
						if auth == ProxyBasic {
							lastGate, absentGate = DenyWithoutBasicAuth, SetRemoteHeaders
						}
						if len(position[absentGate]) != 0 {
							t.Fatalf("%+v: unexpected step %d in %v", shape, absentGate, plan)
						}
						order := []Kind{ForwardAuth, DenyWithoutIdentity, DenyWithoutCapability, lastGate}
						previous := position[StripIdentity][1]
						if len(position[StripIdentity]) != 2 || position[StripIdentity][0] != 0 {
							t.Fatalf("%+v: strips %v", shape, position[StripIdentity])
						}
						for _, kind := range order {
							if len(position[kind]) != 1 || position[kind][0] <= previous {
								t.Fatalf("%+v: %d out of order in %v", shape, kind, plan)
							}
							previous = position[kind][0]
						}
						if previous >= position[Proxy][0] {
							t.Fatalf("%+v: remote headers after the proxy", shape)
						}
					}
				}
			}
		}
	}
}

func TestAdmit(t *testing.T) {
	admit := func(mode string, onDemand bool, static, trusted []string) (Fault, int) {
		_, fault, at := Admit(mode, onDemand, static, trusted, registry, 0, 0, false)
		return fault, at
	}
	for _, tc := range []struct {
		name     string
		mode     string
		onDemand bool
		static   []string
		trusted  []string
		fault    Fault
		at       int
	}{
		{"identity", "identity", false, []string{"X-Env"}, []string{"Remote-User"}, FaultNone, -1},
		{"unknown mode", "token", false, nil, nil, FaultAuthMode, -1},
		{"empty mode", "", false, nil, nil, FaultAuthMode, -1},
		{"static identity header", "public", false, []string{"X-Env", "remote-user"}, nil, FaultStaticIdentity, 1},
		{"static underscore", "public", false, []string{"remote_user"}, nil, FaultStaticIdentity, 0},
		{"static remote prefix", "public", false, []string{"Remote_Foo"}, nil, FaultStaticIdentity, 0},
		{"static authentik prefix", "public", false, []string{"X_Authentik-Foo"}, nil, FaultStaticIdentity, 0},
		{"static forwarded", "public", false, []string{"Forwarded"}, nil, FaultStaticIdentity, 0},
		{"static forwarded prefix", "public", false, []string{"X_Forwarded-Host"}, nil, FaultStaticIdentity, 0},
		{"static original prefix", "public", false, []string{"x-original_url"}, nil, FaultStaticIdentity, 0},
		{"static host header", "identity", false, []string{"Host"}, nil, FaultNone, -1},
		{"static real address", "identity", false, []string{"X_Real_IP"}, nil, FaultStaticIdentity, 0},
		{"static rewritten URL", "identity", false, []string{"X-Rewrite_Url"}, nil, FaultStaticIdentity, 0},
		{"static upper case", "identity", false, []string{"X-AUTHENTIK-GROUPS"}, nil, FaultStaticIdentity, 0},
		{"static plus", "public", false, []string{"+X"}, nil, FaultStaticLead, 0},
		{"static minus", "public", false, []string{"-X"}, nil, FaultStaticLead, 0},
		{"static query", "public", false, []string{"?X"}, nil, FaultStaticLead, 0},
		{"static empty", "public", false, []string{""}, nil, FaultStaticLead, 0},
		{"trusted on public", "public", false, nil, []string{"Remote-User"}, FaultTrustedAuth, -1},
		{"trusted on upstream", "upstream", false, nil, []string{"Remote-User"}, FaultTrustedAuth, -1},
		{"trusted unregistered", "identity", false, nil, []string{"Remote-User", "X-Other"}, FaultTrustedUnknown, 1},
		{"trusted case differs", "identity", false, nil, []string{"remote-user"}, FaultTrustedUnknown, 0},
		{"on-demand upstream", "upstream", true, nil, nil, FaultOnDemandUpstream, -1},
		{"on-demand public", "public", true, nil, nil, FaultNone, -1},
		{"on-demand identity", "identity", true, nil, nil, FaultNone, -1},
		{"on-demand proxy-basic", "proxy-basic", true, nil, nil, FaultNone, -1},
		{"proxy-basic static authorization", "proxy-basic", false, []string{"X-Env", "authorization"}, nil, FaultStaticAuthorization, 1},
		{"proxy-basic trusted headers", "proxy-basic", false, nil, []string{"Remote-User"}, FaultTrustedAuth, -1},
	} {
		if fault, at := admit(tc.mode, tc.onDemand, tc.static, tc.trusted); fault != tc.fault || at != tc.at {
			t.Errorf("%s: fault %d at %d, want %d at %d", tc.name, fault, at, tc.fault, tc.at)
		}
	}
}

func TestCoversRequiresEveryWrittenHeader(t *testing.T) {
	if !Covers(registry) {
		t.Fatal("registry covering every header was refused")
	}
	for _, name := range RequiredHeaders() {
		without := slices.DeleteFunc(slices.Clone(registry), func(h string) bool { return strings.EqualFold(h, name) })
		if Covers(without) {
			t.Errorf("registry without %s was accepted", name)
		}
		lowered := slices.Clone(registry)
		for i := range lowered {
			lowered[i] = strings.ToLower(lowered[i])
		}
		if !Covers(lowered) {
			t.Errorf("header names are case-insensitive: %s", name)
		}
	}
	if Covers(nil) {
		t.Error("empty registry accepted")
	}
}

func TestOwnCapabilityAcceptsOnlyThisService(t *testing.T) {
	for _, tc := range []struct {
		required, service, id string
		ok                    bool
	}{
		{"application.photos.access", "photos", "access", true},
		{"application.vm-oci-probe.access", "vm-oci-probe", "access", true},
		{"application.other.access", "photos", "", false},
		{"application.photos.", "photos", "", false},
		{"application.photos.Access", "photos", "", false},
		{"application.photos.a|b", "photos", "", false},
		{"application.photos.a b", "photos", "", false},
		{"nas_admin", "photos", "", false},
		{"", "photos", "", false},
		{"application.photos.access", "Photos", "", false},
		{"application..access", "", "", false},
	} {
		id, ok := OwnCapability(tc.required, tc.service)
		if ok != tc.ok || id != tc.id {
			t.Errorf("OwnCapability(%q, %q) = %q, %v", tc.required, tc.service, id, ok)
		}
	}
}

func TestValidIDMatchesTheServiceGrammar(t *testing.T) {
	grammar := regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	for _, s := range []string{"", "a", "A", "a-b", "-a", "a_b", "a.b", "1a", strings.Repeat("a", 64), strings.Repeat("a", 65), "a\n", "é"} {
		if ValidID(s) != grammar.MatchString(s) {
			t.Errorf("ValidID(%q) disagrees with the grammar", s)
		}
	}
}

func TestNoPipe(t *testing.T) {
	if !NoPipe("nas_admin") || !NoPipe("") || NoPipe("a|b") {
		t.Fatal("NoPipe")
	}
}

func TestGroupsGrantWholeEntriesOnly(t *testing.T) {
	const capability, admin = "application.photos.access", "nas_admin"
	for groups, want := range map[string]bool{
		"":                           false,
		"x|nas_admin_evil":           false,
		"nas_admin, x":               false,
		"x, nas_admin":               false,
		"nas_admin,x":                false,
		"a||b":                       false,
		"|":                          false,
		"nas_admin":                  true,
		"x|nas_admin":                true,
		"nas_admin|x":                true,
		"x|nas_admin|y":              true,
		capability:                   true,
		"y|" + capability:            true,
		capability + "-extra":        false,
		"nas_admins":                 false,
		"Nas_Admin":                  false,
		"nas_admin\n":                false,
		"application.photos.access ": false,
	} {
		if got := GroupsGrant(groups, capability, admin); got != want {
			t.Errorf("GroupsGrant(%q) = %v, want %v", groups, got, want)
		}
	}
}
