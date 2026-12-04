package v2request

const (
	RollbackArmed   = "armed"
	RollbackClaimed = "claimed"
)

// ClaimRollback transitions an armed record, or creates the initial claim
// when a pinned recovery invocation arrives without a record.
//
// @ ensures claimed == (!recordExists || (state == RollbackArmed && commandMatches))
// @ ensures claimed ==> next == RollbackClaimed
// @ ensures !claimed ==> next == state
// @ decreases
func ClaimRollback(recordExists bool, state string, commandMatches bool) (next string, claimed bool) {
	if recordExists && (state != RollbackArmed || !commandMatches) {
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
