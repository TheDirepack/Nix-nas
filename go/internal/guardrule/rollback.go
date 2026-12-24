// Package guardrule decides when a guarded change is rolled back.
package guardrule

const (
	RollbackArmed   = "armed"
	RollbackClaimed = "claimed"
)

// ClaimRollback transitions an armed record. Without a record, only the
// failure-hook entry point, which can run before arming finishes, creates
// the initial claim; a stale timer firing after collection claims nothing.
//
// @ ensures claimed == (recordExists ? (state == RollbackArmed && commandMatches) : fromRecoveryHook)
// @ ensures claimed ==> next == RollbackClaimed
// @ ensures !claimed ==> next == state
// @ decreases
func ClaimRollback(recordExists bool, state string, commandMatches, fromRecoveryHook bool) (next string, claimed bool) {
	if recordExists && (state != RollbackArmed || !commandMatches) || !recordExists && !fromRecoveryHook {
		return state, false
	}
	return RollbackClaimed, true
}

// RollbackExecutionAllowed requires the claim and successful durable storage.
//
// @ ensures allowed == (claimed && persisted)
// @ decreases
func RollbackExecutionAllowed(claimed, persisted bool) (allowed bool) {
	return claimed && persisted
}
