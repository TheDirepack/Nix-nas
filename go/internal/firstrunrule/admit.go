package firstrunrule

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

// Resumption is what FirstRun does with the recorded completion.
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

ghost
decreases
pure func hexSpec(c byte) bool { return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') }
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

// lowerHex reports exactly n lowercase hexadecimal digits.
//
// @ ensures res ==> len(s) == n
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> hexSpec(s[i])
// @ decreases
func lowerHex(s string, n int) (res bool) {
	if len(s) != n {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> hexSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidJobID accepts the 24 lowercase hex digits that name a job result file.
//
// @ ensures res ==> len(s) == 24
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> hexSpec(s[i])
// @ decreases
func ValidJobID(s string) (res bool) { return lowerHex(s, 24) }

// ValidReservation accepts the 32 lowercase hex digits of an operation reservation.
//
// @ ensures res ==> len(s) == 32
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> hexSpec(s[i])
// @ decreases
func ValidReservation(s string) (res bool) { return lowerHex(s, 32) }
