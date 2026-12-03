package v2request

// MayClaimRollback admits the first claim of an armed command or the recovery
// hook that runs before there is a durable timer record.
//
// @ ensures allowed == (!recordExists || (armed && commandMatches))
func MayClaimRollback(recordExists, armed, commandMatches bool) (allowed bool) {
	return !recordExists || (armed && commandMatches)
}
