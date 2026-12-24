package healthrule

import (
	"strings"
	"testing"
)

func TestObserveReadsTheReportOfSystemd(t *testing.T) {
	for _, test := range []struct {
		report           string
		expected, finite bool
		problem          string
		verdict          Verdict
	}{
		{"ActiveState=active", true, false, "", Fine},
		{"ActiveState=refreshing", true, false, "", Fine},
		{"ActiveState=maintenance", true, false, "", NotObserved},
		{"", true, false, "", NotObserved},
		{"ActiveState=inactive", false, false, "", Fine},
		{"ActiveState=inactive", true, false, "x is stopped", IsStopped},
		{"ActiveState=inactive LoadState=not-found", true, false, "x is not installed", IsStopped},
		// Before the first start both results are "no".
		{"ActiveState=inactive ConditionResult=no ConditionTimestampMonotonic=0 AssertResult=no", true, false, "x is stopped", IsStopped},
		{"ActiveState=inactive Result=success ConditionResult=no ConditionTimestampMonotonic=9", true, true, "x was skipped", WasSkipped},
		{"ActiveState=inactive ConditionResult=yes AssertResult=no AssertTimestampMonotonic=9", true, false, "x was refused", WasRefused},
		{"ActiveState=inactive Result=success ExecMainStartTimestampMonotonic=9", true, true, "", Fine},
		{"ActiveState=inactive Result=success ExecMainStartTimestampMonotonic=0", true, true, "x is stopped", IsStopped},
		{"ActiveState=activating", true, false, "x is starting", IsStarting},
		{"ActiveState=deactivating", true, false, "x is stopping", IsStopping},
		{"ActiveState=activating SubState=auto-restart NRestarts=3", false, false, "x failed and restarts (3 so far)", IsRestarting},
		{"ActiveState=failed Result=start-limit-hit", false, false, "x used up its start attempts", IsExhausted},
		{"ActiveState=failed Result=exit-code", true, false, "x failed (exit-code)", IsBroken},
		{"ActiveState=failed", true, false, "x failed", IsBroken},
	} {
		state := UnitState{}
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
