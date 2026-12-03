package v2request

import "testing"

func TestSelectOperation(t *testing.T) {
	for _, test := range []struct {
		bundle  bool
		storage bool
		want    Operation
	}{
		{false, false, Invalid},
		{true, false, ApplyBundle},
		{false, true, PrepareStorage},
		{true, true, Invalid},
	} {
		if got := SelectOperation(test.bundle, test.storage); got != test.want {
			t.Errorf("SelectOperation(%t, %t) = %v, want %v", test.bundle, test.storage, got, test.want)
		}
	}
}

func TestFirewallOwnershipRejectsMalformedNames(t *testing.T) {
	for _, name := range []string{
		"nas-lan",
		"nv2x0123456789ab",
		"nv2h0123456789ag",
		"nv2z0123456789AB",
	} {
		if OwnsFirewallObject(name) {
			t.Errorf("accepted unowned name %q", name)
		}
	}
	if !OwnsFirewallObject("nv2z0123456789ab") {
		t.Error("rejected an owned zone")
	}
}

func TestBlueprintOwnershipRejectsMalformedSlugs(t *testing.T) {
	for _, name := range []string{"operator", "v2--app", "v2-app/other", "v2-A", "v2", "v2."} {
		if OwnsBlueprintApplication(name) {
			t.Errorf("accepted unowned slug %q", name)
		}
	}
	if !OwnsBlueprintApplication("v2-demo-web") {
		t.Error("rejected an owned application")
	}
}
