package identityrule

// Interrupted is what a new Syncthing reconciliation does with the journal
// that an earlier one left.
type Interrupted int

const (
	// AdoptCommitted: the earlier run finished its changes. The journal is the
	// authority for the ownership; a state that differs is written again.
	AdoptCommitted Interrupted = iota
	// ResumeInterrupted: some of the changes may exist. The objects of the
	// journal count as owned.
	ResumeInterrupted
	// DropFinished: the ownership was written, only the journal remained.
	DropFinished
	// RefuseGeneration: the journal does not describe its own configuration.
	RefuseGeneration
	// RefuseState: the ownership changed after the journal was written.
	RefuseState
)

// Phase is how far a journaled reconciliation came.
type Phase int

const (
	Prepared Phase = iota
	Mutated
	Committed
)

// DecideInterrupted reads the facts of a journal: sameGeneration says that its
// generation is the one of its desired configuration, previousIsState that the
// recorded ownership is still the one from before the run, and nextIsState that
// it is exactly the one the run was to write. Ownership is what permits a
// deletion, so nothing but these exact matches adopts any.
//
// @ ensures res == AdoptCommitted ==> phase == Committed && sameGeneration
// @ ensures res == ResumeInterrupted ==> phase != Committed && sameGeneration && previousIsState
// @ ensures res == DropFinished ==> phase == Mutated && sameGeneration && !previousIsState && nextIsState
// @ ensures !sameGeneration ==> res == RefuseGeneration
// @ decreases
func DecideInterrupted(phase Phase, sameGeneration, previousIsState, nextIsState bool) (res Interrupted) {
	switch {
	case !sameGeneration:
		return RefuseGeneration
	case phase == Committed:
		return AdoptCommitted
	case previousIsState:
		return ResumeInterrupted
	case phase == Mutated && nextIsState:
		return DropFinished
	}
	return RefuseState
}
