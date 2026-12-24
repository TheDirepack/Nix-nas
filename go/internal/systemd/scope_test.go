package systemd

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

func TestManagedTimersCarryTheProtectedScope(t *testing.T) {
	var schedule Schedule
	schedule.Calendar = sp("daily")
	managed, content, err := Timer("job", "nas-v2-job.service", 0, schedule, true)
	if err != nil {
		t.Fatal(err)
	}
	if managed != "nas-v2-timer-job-0.timer" {
		t.Fatalf("timer name = %q", managed)
	}
	rendered := strings.SplitN(string(content), "[Timer]", 2)[0]
	for _, line := range unittext.ProtectedLines {
		if !slices.Contains(strings.Split(rendered, "\n"), line) {
			t.Errorf("managed timer omitted %q:\n%s", line, rendered)
		}
	}
	// No V2 owner restores an unmanaged timer after unlock, so it keeps its
	// NixOS lifecycle.
	_, content, err = Timer("job", "nas-v2-job.service", 0, schedule, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.SplitN(string(content), "[Timer]", 2)[0]; strings.Contains(got, "PartOf=") ||
		strings.Contains(got, "ConditionPathExists=") {
		t.Errorf("unmanaged timer gained the protected scope:\n%s", content)
	}
}

func TestActivationSocketsCarryTheProtectedScope(t *testing.T) {
	var input ActivationInput
	input.Service, input.Owner = "demo-web", "nas-v2-demo.service"
	input.IdleSeconds = 90
	input.RouteIDs = map[string]json.RawMessage{"root": nil}
	var route appmodel.Route
	route.Service, route.Route = "demo-web", "root"
	route.Target.Type, route.Target.Host, route.Target.Port = "http", "127.0.0.1", 8080
	input.DerivedRoutes = []appmodel.Route{route}
	units, err := ProjectActivation(input, "/usr/bin/systemctl")
	if err != nil {
		t.Fatal(err)
	}
	if len(units) != 1 {
		t.Fatalf("units = %+v", units)
	}
	// A listening socket would otherwise accept requests and start the owner's
	// dependencies while locked; it stops and gates like its owner.
	socket := strings.SplitN(units[0].Socket, "[Socket]", 2)[0]
	for _, line := range unittext.ProtectedLines {
		if !slices.Contains(strings.Split(socket, "\n"), line) {
			t.Errorf("activation socket omitted %q:\n%s", line, units[0].Socket)
		}
	}
}

func sp(value string) *string { return &value }
