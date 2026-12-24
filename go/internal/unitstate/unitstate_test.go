package unitstate

import (
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/healthrule"
)

func TestObserveReadsTheReportOfSystemd(t *testing.T) {
	for _, test := range []struct {
		report           string
		expected, finite bool
		problem          string
		verdict          healthrule.Verdict
	}{
		{"ActiveState=active", true, false, "", healthrule.Fine},
		{"ActiveState=refreshing", true, false, "", healthrule.Fine},
		{"ActiveState=maintenance", true, false, "", healthrule.NotObserved},
		{"", true, false, "", healthrule.NotObserved},
		{"ActiveState=inactive", false, false, "", healthrule.Fine},
		{"ActiveState=inactive", true, false, "x is stopped", healthrule.IsStopped},
		{"ActiveState=inactive LoadState=not-found", true, false, "x is not installed", healthrule.IsStopped},
		// Before the first start both results are "no".
		{"ActiveState=inactive ConditionResult=no ConditionTimestampMonotonic=0 AssertResult=no", true, false, "x is stopped", healthrule.IsStopped},
		{"ActiveState=inactive Result=success ConditionResult=no ConditionTimestampMonotonic=9", true, true, "x was skipped", healthrule.WasSkipped},
		{"ActiveState=inactive ConditionResult=yes AssertResult=no AssertTimestampMonotonic=9", true, false, "x was refused", healthrule.WasRefused},
		{"ActiveState=inactive Result=success ExecMainStartTimestampMonotonic=9", true, true, "", healthrule.Fine},
		{"ActiveState=inactive Result=success ExecMainStartTimestampMonotonic=0", true, true, "x is stopped", healthrule.IsStopped},
		{"ActiveState=activating", true, false, "x is starting", healthrule.IsStarting},
		{"ActiveState=deactivating", true, false, "x is stopping", healthrule.IsStopping},
		{"ActiveState=activating SubState=auto-restart NRestarts=3", false, false, "x failed and restarts (3 so far)", healthrule.IsRestarting},
		{"ActiveState=failed Result=start-limit-hit", false, false, "x used up its start attempts", healthrule.IsExhausted},
		{"ActiveState=failed Result=exit-code", true, false, "x failed (exit-code)", healthrule.IsBroken},
		{"ActiveState=failed", true, false, "x failed", healthrule.IsBroken},
	} {
		state := State{}
		for _, field := range strings.Fields(test.report) {
			key, value, _ := strings.Cut(field, "=")
			state[key] = value
		}
		problem, verdict := Observe("x", state, test.expected, test.finite)
		if verdict != test.verdict || !strings.HasPrefix(problem, test.problem) || test.problem == "" && problem != "" {
			t.Errorf("%q: %q, verdict %d", test.report, problem, verdict)
		}
	}
}
