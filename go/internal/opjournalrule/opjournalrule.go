// Package opjournalrule decides whether a persisted operation journal may be
// replaced, resumed, acknowledged or recovered, and which step or operation
// event is legal in which state. Every function is pure over
// facts the caller read from the journal and is verified with Gobra;
// internal/opjournal acts only on these verdicts.
package opjournalrule

// Open is the decision for opening a workflow's journal.
type Open int

const (
	OpenCreate        Open = 0
	OpenResume        Open = 1
	OpenRefuseSchema  Open = 2
	OpenRefuseForeign Open = 3
	OpenRefuseDiffers Open = 4
	OpenRefuseManual  Open = 5
	OpenRefuseStatus  Open = 6
)

// Acknowledge is the decision for acknowledging manual recovery.
type Acknowledge int

const (
	AcknowledgeAllowed     Acknowledge = 0
	AcknowledgeMissing     Acknowledge = 1
	AcknowledgeForeign     Acknowledge = 2
	AcknowledgeNotAwaiting Acknowledge = 3
)

/*@
ghost
decreases
pure func OpenSpec(present bool, state State, schemaOK, workflowOK, fingerprintOK bool) Open {
	return !present ? OpenCreate :
		FinishedSpec(state) ? (schemaOK ? OpenCreate : OpenRefuseSchema) :
		!schemaOK || !workflowOK ? OpenRefuseForeign :
		!ActiveSpec(state) && state != Manual ? OpenRefuseStatus :
		!fingerprintOK ? OpenRefuseDiffers :
		state == Manual ? OpenRefuseManual :
		OpenResume
}

ghost
decreases
pure func AcknowledgeSpec(present, schemaOK, workflowOK, awaiting bool) Acknowledge {
	return !present ? AcknowledgeMissing :
		!workflowOK || !schemaOK ? AcknowledgeForeign :
		!awaiting ? AcknowledgeNotAwaiting :
		AcknowledgeAllowed
}
@*/

// Decide names what Open does with the journal found at the path: present
// says one was read, and state is its status. An unfinished journal resumes
// only for the same schema, workflow and fingerprint, and never while it
// awaits manual recovery or carries an unknown status; a finished one is
// replaced only when its schema is known.
//
// @ ensures res == OpenSpec(present, state, schemaOK, workflowOK, fingerprintOK)
// @ ensures res == OpenResume ==> present && ActiveSpec(state) && schemaOK && workflowOK && fingerprintOK
// @ ensures res == OpenCreate ==> !present || (FinishedSpec(state) && schemaOK)
// @ decreases
func Decide(present bool, state State, schemaOK, workflowOK, fingerprintOK bool) (res Open) {
	if !present {
		return OpenCreate
	}
	if state == Complete || state == Cancelled {
		if !schemaOK {
			return OpenRefuseSchema
		}
		return OpenCreate
	}
	if !schemaOK || !workflowOK {
		return OpenRefuseForeign
	}
	if !active(state) && state != Manual {
		return OpenRefuseStatus
	}
	if !fingerprintOK {
		return OpenRefuseDiffers
	}
	if state == Manual {
		return OpenRefuseManual
	}
	return OpenResume
}

// DecideAcknowledge admits a manual-recovery acknowledgement only for a
// journal of this workflow and schema that is awaiting it.
//
// @ ensures res == AcknowledgeSpec(present, schemaOK, workflowOK, awaiting)
// @ ensures res == AcknowledgeAllowed ==> present && schemaOK && workflowOK && awaiting
// @ decreases
func DecideAcknowledge(present, schemaOK, workflowOK, awaiting bool) (res Acknowledge) {
	if !present {
		return AcknowledgeMissing
	}
	if !workflowOK || !schemaOK {
		return AcknowledgeForeign
	}
	if !awaiting {
		return AcknowledgeNotAwaiting
	}
	return AcknowledgeAllowed
}
