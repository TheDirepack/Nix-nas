package v2request

import (
	"regexp"
	"strings"
	"testing"
)

func FuzzRequestValidators(f *testing.F) {
	for _, input := range []string{"", "abc-9", "A@instance.service", "--help", "naïve", "x\x00y", "x\ny", "x\ry", strings.Repeat("a", 49)} {
		f.Add(input)
	}
	session := regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	unit := regexp.MustCompile(`^[a-zA-Z0-9_.@:][a-zA-Z0-9_.@:-]*$`)
	f.Fuzz(func(t *testing.T, input string) {
		if ValidSessionInstance(input) != session.MatchString(input) {
			t.Errorf("session validator disagrees with grammar for %q", input)
		}
		if SafeSystemdUnitToken(input) != unit.MatchString(input) {
			t.Errorf("systemd operand validator disagrees with grammar for %q", input)
		}
		if SafeDirectiveValue(input) != !strings.ContainsAny(input, "\x00\n\r") {
			t.Errorf("directive validator disagrees with byte rules for %q", input)
		}
	})
}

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

func TestClaimRollback(t *testing.T) {
	for _, test := range []struct {
		name, state                  string
		exists, matches, wantClaimed bool
	}{
		{name: "early recovery", wantClaimed: true},
		{name: "armed command", state: RollbackArmed, exists: true, matches: true, wantClaimed: true},
		{name: "different command", state: RollbackArmed, exists: true},
		{name: "already claimed", state: RollbackClaimed, exists: true, matches: true},
		{name: "unknown state", state: "unknown", exists: true, matches: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			wantState := test.state
			if test.wantClaimed {
				wantState = RollbackClaimed
			}
			state, claimed := ClaimRollback(test.exists, test.state, test.matches)
			if state != wantState || claimed != test.wantClaimed {
				t.Errorf("next = %q, %t, want %q, %t", state, claimed, wantState, test.wantClaimed)
			}
			for _, persisted := range []bool{false, true} {
				if RollbackExecutionAllowed(claimed, persisted) != (test.wantClaimed && persisted) {
					t.Errorf("unexpected execution decision for persisted = %t", persisted)
				}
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

func TestMatchesDesiredSnapshot(t *testing.T) {
	if !MatchesDesiredSnapshot("snapshot", "snapshot") {
		t.Error("rejected the exact snapshot digest")
	}
	if MatchesDesiredSnapshot("", "") || MatchesDesiredSnapshot("snapshot", "new") {
		t.Error("accepted a missing or mismatched snapshot digest")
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
