package firststartrule

import "github.com/TheDirepack/Nix-nas/go/internal/opjournalrule"

/*@
// OpenSpec holds for a journal whose run was still going when it was left.
ghost
decreases
pure func OpenSpec(state opjournalrule.State) bool {
	return state == opjournalrule.Pending || state == opjournalrule.Running || state == opjournalrule.Resuming
}

// EndingSpec holds for a journal that a published completion may end: one that
// was left open, one that an operator acknowledged, and one that failed in the
// final step itself. It never holds for one that waits for an operator.
ghost
decreases
pure func EndingSpec(state opjournalrule.State, atFinal bool) bool {
	return OpenSpec(state) || state == opjournalrule.Reconciled || (state == opjournalrule.Failed && atFinal)
}
@*/

// ending decides EndingSpec.
//
// @ ensures res == EndingSpec(state, atFinal)
// @ decreases
func ending(state opjournalrule.State, atFinal bool) (res bool) {
	return state == opjournalrule.Pending || state == opjournalrule.Running || state == opjournalrule.Resuming ||
		state == opjournalrule.Reconciled || (state == opjournalrule.Failed && atFinal)
}

// Evidence says where a journal holds the report of a finished first start.
type Evidence int

const (
	// NoEvidence: the run did not reach its final step.
	NoEvidence Evidence = iota
	EvidenceResult
	EvidenceStep
	EvidencePending
	// EvidenceForeign: the journal belongs to another operation.
	EvidenceForeign
	// EvidenceUnproved: the journal is complete without its final step.
	EvidenceUnproved
	// EvidenceStopped: the journal waits for an operator.
	EvidenceStopped
	// EvidenceEarly: the run failed before its final step.
	EvidenceEarly
)

// FindEvidence decides whether a journal proves a completion that its state
// file lacks. final says that the final step is recorded complete, pending that
// a report was prepared, and atFinal that the final step is the current one.
//
// @ ensures res == EvidenceResult ==> firstStart && final && state == opjournalrule.Complete
// @ ensures res == EvidenceStep ==> firstStart && final && EndingSpec(state, atFinal)
// @ ensures res == EvidencePending ==> firstStart && pending && !final && EndingSpec(state, atFinal)
// @ ensures res == NoEvidence ==> state != opjournalrule.Complete && !final && !pending
// @ ensures state != opjournalrule.Complete && !final && !pending ==> res == NoEvidence
// @ decreases
func FindEvidence(state opjournalrule.State, firstStart, final, pending, atFinal bool) (res Evidence) {
	complete := state == opjournalrule.Complete
	switch {
	case !complete && !final && !pending:
		return NoEvidence
	case !firstStart:
		return EvidenceForeign
	case complete && !final:
		return EvidenceUnproved
	case complete:
		return EvidenceResult
	case state == opjournalrule.Failed && !atFinal:
		return EvidenceEarly
	case !ending(state, atFinal):
		return EvidenceStopped
	case final:
		return EvidenceStep
	}
	return EvidencePending
}

// Settlement is what setup does with its journal once the completion report is
// published.
type Settlement int

const (
	// SettleDone: the journal already says so.
	SettleDone Settlement = iota
	// SettleNow: the journal ends with the published report.
	SettleNow
	SettleForeign
	// SettleDiffers: the journal belongs to a run with another plan.
	SettleDiffers
	// SettleStopped: the journal waits for an operator.
	SettleStopped
	// SettleUnproved: nothing in the journal shows that the run came to its end.
	SettleUnproved
)

// Settle decides whether the published report ends a journal. samePlan compares
// the plan the journal was opened with, sameResult the plan of its own result
// and samePending the one of its prepared report. A run that failed or was
// acknowledged ends only with evidence of its final step.
//
// @ ensures res == SettleDone ==> firstStart && samePlan && sameResult && state == opjournalrule.Complete
// @ ensures res == SettleNow ==> firstStart && samePlan && EndingSpec(state, atFinal)
// @ ensures res == SettleNow && !OpenSpec(state) ==> final || samePending || atFinal
// @ ensures state == opjournalrule.Manual || state == opjournalrule.Unknown || state == opjournalrule.Cancelled ==> res != SettleNow && res != SettleDone
// @ decreases
func Settle(state opjournalrule.State, firstStart, samePlan, sameResult, final, samePending, atFinal bool) (res Settlement) {
	switch {
	case !firstStart:
		return SettleForeign
	case state != opjournalrule.Complete && !ending(state, atFinal):
		return SettleStopped
	case !samePlan:
		return SettleDiffers
	case state == opjournalrule.Complete:
		if !sameResult {
			return SettleDiffers
		}
		return SettleDone
	case state == opjournalrule.Reconciled && !final && !samePending && !atFinal:
		return SettleUnproved
	}
	return SettleNow
}

// Entry is what a new attempt does with the journal that it finds while no
// completion state exists.
type Entry int

const (
	// EnterEnrolled: there is no journal; a fresh installation must prove itself.
	EnterEnrolled Entry = iota
	// EnterJournal: the journal decides whether the run resumes.
	EnterJournal
	EntryForeign
	EntryUnknown
	// EntryCompleted: the journal came to the final step.
	EntryCompleted
)

// Enter admits a run beside an existing journal only when that is a first-start
// journal of a known status that never came to its final step.
//
// @ ensures res == EnterEnrolled ==> !present
// @ ensures !present ==> res == EnterEnrolled
// @ ensures res == EnterJournal ==> firstStart && state != opjournalrule.Unknown && !final && !pending && !atFinal
// @ decreases
func Enter(present bool, state opjournalrule.State, firstStart, final, pending, atFinal bool) (res Entry) {
	switch {
	case !present:
		return EnterEnrolled
	case !firstStart:
		return EntryForeign
	case state == opjournalrule.Unknown:
		return EntryUnknown
	case final || pending || atFinal:
		return EntryCompleted
	}
	return EnterJournal
}
