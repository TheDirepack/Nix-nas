package firststartrule

import "github.com/TheDirepack/Nix-nas/go/internal/inputrule"

// Admission is what first start does at entry.
type Admission int

// Admissions, in the order Admit checks them.
const (
	Proceed Admission = iota
	StateUnreadable
	StateUnsupported
	StateComplete
	JournalUnreadable
	JournalUnsupported
	JournalComplete
)

// Admit refuses to initialize an appliance again. The durable state and the
// journal are each authority: a state that cannot be read, has an unsupported
// status or says complete, and a journal that cannot be read or is complete,
// all refuse. Only an absent state and no completed journal proceed.
//
// @ ensures res == Proceed ==> !stateUnreadable && !statePresent && !journalUnreadable && !journalComplete
// @ ensures !stateUnreadable && !statePresent && !journalUnreadable && !journalComplete ==> res == Proceed
// @ ensures res == StateComplete ==> statePresent && stateComplete
// @ ensures res == JournalComplete ==> journalComplete && journalIdentityOK
// @ decreases
func Admit(stateUnreadable, statePresent, stateComplete, journalUnreadable, journalComplete, journalIdentityOK bool) (res Admission) {
	if stateUnreadable {
		return StateUnreadable
	}
	if statePresent {
		if !stateComplete {
			return StateUnsupported
		}
		return StateComplete
	}
	if journalUnreadable {
		return JournalUnreadable
	}
	if journalComplete {
		if !journalIdentityOK {
			return JournalUnsupported
		}
		return JournalComplete
	}
	return Proceed
}

// Resumption is what FirstStart does with the recorded completion.
type Resumption int

// Resumptions.
const (
	Run Resumption = iota
	Finish
	RefuseDifferent
)

// Resume runs first start only when no completion is recorded; a recorded one
// only finishes its own journal, and only for the plan it completed.
//
// @ ensures res == Run ==> !recorded
// @ ensures res == Finish ==> recorded && sameDigest
// @ ensures res == RefuseDifferent ==> recorded && !sameDigest
// @ decreases
func Resume(recorded, sameDigest bool) (res Resumption) {
	if !recorded {
		return Run
	}
	if sameDigest {
		return Finish
	}
	return RefuseDifferent
}

/*@
ghost
decreases
pure func JobWriteSpec(existing, next string) bool {
	return (existing == "" && (next == "running" || next == "failed")) ||
		(existing == "running" && (next == "complete" || next == "failed"))
}
@*/

// JobWrite reports whether a job document with status existing (empty when
// there is none) may be replaced by one with status next. A finished document
// never changes, so a completed job cannot be reopened or turned into a failure.
//
// @ ensures res == JobWriteSpec(existing, next)
// @ decreases
func JobWrite(existing, next string) (res bool) {
	return (existing == "" && (next == "running" || next == "failed")) ||
		(existing == "running" && (next == "complete" || next == "failed"))
}

// ValidJobID accepts the 24 lowercase hex digits that name a job result file.
//
// @ ensures res == inputrule.ExactSpec(s, inputrule.LowerHex, 24)
// @ decreases
func ValidJobID(s string) (res bool) { return inputrule.Exact(s, inputrule.LowerHex, 24) }
