package applyrule

// Restoration is what follows a failed apply.
type Restoration int

const (
	// RestoreNothing: no revision was ever applied.
	RestoreNothing Restoration = iota
	// RestoreSuperseded: someone edited the desired state after the failed apply
	// read it. The edit stays and gets an apply of its own.
	RestoreSuperseded
	// RestoreUseless: the failed revision is the only one that ever worked.
	RestoreUseless
	// RestoreRevision: the returned revision becomes the desired one.
	RestoreRevision
)

// RestoreDesired decides which revision follows a failed apply. applied and previous
// are the last two revisions that worked. failed is the revision that did not,
// or "". current says that the desired state still has the files of the failed
// revision, and attempted that it has the files that the failed apply read.
//
// @ ensures res == RestoreRevision ==> target != "" && (target == applied || target == previous)
// @ ensures res == RestoreRevision && target != applied ==> failed == applied && current
// @ ensures res == RestoreRevision && failed != "" ==> current || attempted
// @ ensures res == RestoreRevision && target == failed && current && failed != "" ==> previous == applied
// @ ensures res != RestoreRevision ==> target == ""
// @ ensures applied == "" ==> res == RestoreNothing
// @ decreases
func RestoreDesired(applied, previous, failed string, current, attempted bool) (target string, res Restoration) {
	if applied == "" {
		return "", RestoreNothing
	}
	if failed != "" && !current && !attempted {
		return "", RestoreSuperseded
	}
	if failed != applied || !current {
		return applied, RestoreRevision
	}
	if previous == "" {
		return "", RestoreUseless
	}
	return previous, RestoreRevision
}
