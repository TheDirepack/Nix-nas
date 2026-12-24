package main

import (
	"encoding/json"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func TestPodmanNetworkVRFMatchesNMState(t *testing.T) {
	raw := []byte(`{"schemaVersion":3,"services":{"demo":{"network":{"mode":"isolated","vlanParent":"enp1s0","vlanId":42}}}}`)
	var effective appmodel.Network
	if err := json.Unmarshal(raw, &effective); err != nil {
		t.Fatal(err)
	}
	var topology vlanEffective
	if err := json.Unmarshal(raw, &topology); err != nil {
		t.Fatal(err)
	}
	desired, err := compileVLANs(topology, "")
	if err != nil {
		t.Fatal(err)
	}
	vrf, err := appmodel.VRF(effective.Services["demo"].Network)
	if err != nil || vrf == "" {
		t.Fatalf("Podman VRF = %q (%v)", vrf, err)
	}
	for _, link := range desired.Interfaces {
		if link.Type == "vrf" && link.Name == vrf {
			return
		}
	}
	t.Fatalf("Podman VRF %q missing from nmstate interfaces %+v", vrf, desired.Interfaces)
}
