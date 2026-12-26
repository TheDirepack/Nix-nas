package podman

import (
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func TestACreationReachesOnlyTheNetworkOfItsCreator(t *testing.T) {
	const container = `"runtime":{"type":"oci"},"network":{"mode":"isolated","outboundDefault":"deny"}`
	network := decoded[appmodel.Network](t, `{"services":{
		"desk":{`+container+`,"grants":{"create":[{"template":"tool"}]}},
		"desk--one":{`+container+`,"creator":"desk","interfaces":{"api":{"protocol":"tcp","port":8080}}},
		"left":{`+container+`,"creator":"gone","interfaces":{"api":{"protocol":"tcp","port":8080}}},
		"other":{`+container+`}},
		"derived":{"runtime":{"desk":{"ownerUnit":"nas-v2-desk.service"},"desk--one":{"ownerUnit":"nas-v2-desk--one.service"},
			"left":{"ownerUnit":"nas-v2-left.service"},"other":{"ownerUnit":"nas-v2-other.service"}}}}`)
	const own = "Network=nas-v2-own-desk.network:host_interface_name="
	key := appmodel.CreationKey("desk")
	for id, want := range map[string]string{
		"desk":      own + appmodel.Endpoint(key, "desk", ""),
		"desk--one": own + appmodel.Endpoint(key, "desk--one", "") + ",alias=api.desk--one.internal",
		"other":     "",
	} {
		service := network.Services[id]
		lines, err := quadletNetworkLines(id, "", "none", service, service.Network)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(lines, "\n"); want == "" && strings.Contains(got, "nas-v2-own-") || want != "" && !slices.Contains(lines, want) {
			t.Errorf("%s: %s", id, got)
		}
	}
	units, err := ProjectNetworks(network, true)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, unit := range units {
		if strings.HasPrefix(unit.Reference, "nas-v2-own-") {
			names = append(names, unit.Reference)
		}
	}
	// Quadlet refuses a container whose network has no unit, also after its
	// creator is gone.
	if !slices.Equal(names, []string{"nas-v2-own-desk.network", "nas-v2-own-gone.network"}) {
		t.Errorf("networks %v", names)
	}
	flows, err := network.Flows()
	if err != nil || len(flows) != 1 || flows[0].From != appmodel.Endpoint(key, "desk", "") ||
		flows[0].To != appmodel.Endpoint(key, "desk--one", "") || flows[0].Port != 8080 {
		t.Errorf("flows %+v, %v", flows, err)
	}
}
