package v2request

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
