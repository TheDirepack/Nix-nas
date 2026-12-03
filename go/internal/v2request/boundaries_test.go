package v2request

import "testing"

func TestSafeSystemdUnitToken(t *testing.T) {
	for _, token := range []string{"", "--help", "naïve.service", "two words.service", "path/to.service", "unit\n.service"} {
		if SafeSystemdUnitToken(token) {
			t.Errorf("accepted unsafe systemctl token %q", token)
		}
	}
	if !SafeSystemdUnitToken("nas-v2-Test@a_1:b.service") {
		t.Error("rejected an instantiated service")
	}
}

func TestMayClaimRollback(t *testing.T) {
	for _, test := range []struct {
		name                                string
		exists, armed, matches, wantAllowed bool
	}{
		{name: "early recovery", wantAllowed: true},
		{name: "armed command", exists: true, armed: true, matches: true, wantAllowed: true},
		{name: "different command", exists: true, armed: true},
		{name: "already claimed", exists: true, matches: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := MayClaimRollback(test.exists, test.armed, test.matches); got != test.wantAllowed {
				t.Errorf("allowed = %t, want %t", got, test.wantAllowed)
			}
		})
	}
}

func TestReserveNode(t *testing.T) {
	for _, test := range []struct {
		remaining, depth, wantNext int
		wantDecision               NodeDecision
	}{
		{1, MaxYAMLDepth, 0, NodeAccepted},
		{0, MaxYAMLDepth, 0, NodesExceeded},
		{1, MaxYAMLDepth + 1, 1, DepthExceeded},
	} {
		next, decision := ReserveNode(test.remaining, test.depth)
		if next != test.wantNext || decision != test.wantDecision {
			t.Errorf("ReserveNode(%d, %d) = (%d, %v), want (%d, %v)", test.remaining, test.depth, next, decision, test.wantNext, test.wantDecision)
		}
	}
}

func TestCockpitRouteAllowed(t *testing.T) {
	route := CockpitRoute{Service: "cockpit", Exposure: "path", Path: "/cockpit", AuthMode: "identity", Capability: "admin", PathCount: 1}
	if !route.Allowed() {
		t.Fatal("rejected the platform Cockpit route")
	}
	route.Path = "/cockpit/*"
	if route.Allowed() {
		t.Error("accepted a different path for the privileged bridge")
	}
}
