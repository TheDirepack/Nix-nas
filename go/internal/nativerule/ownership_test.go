package nativerule

import "testing"

func TestFirewallOwnershipAcceptsManagedZone(t *testing.T) {
	if !OwnsFirewallObject("nv2z0123456789ab") {
		t.Error("rejected an owned zone")
	}
}

func TestBlueprintOwnershipAcceptsManagedApplication(t *testing.T) {
	if !OwnsBlueprintApplication("v2-demo-web") {
		t.Error("rejected an owned application")
	}
}

func TestSafeHeaderValueAllowsOnlyRequestPlaceholders(t *testing.T) {
	for value, want := range map[string]bool{
		"":                                  true,
		"https":                             true,
		"{http.request.header.Remote-User}": true,
		"a {http.request.host} b":           true,
		"literal } brace":                   true,
		"{env.AUTHENTIK_SECRET}":            false,
		"{file./run/secrets/key}":           false,
		"{http.request":                     false,
		"{http.request.header.{env.X}}":     false,
		"{system.hostname}":                 false,
		"x\ny":                              false,
		"x\x00":                             false,
	} {
		if got := SafeHeaderValue(value); got != want {
			t.Errorf("SafeHeaderValue(%q) = %v, want %v", value, got, want)
		}
	}
}
