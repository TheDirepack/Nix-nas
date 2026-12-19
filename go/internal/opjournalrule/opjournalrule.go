// Package opjournalrule decides whether a persisted operation journal may be
// replaced, resumed, acknowledged or recovered. Every function is pure over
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
)

// Acknowledge is the decision for acknowledging manual recovery.
type Acknowledge int

const (
	AcknowledgeAllowed     Acknowledge = 0
	AcknowledgeMissing     Acknowledge = 1
	AcknowledgeForeign     Acknowledge = 2
	AcknowledgeNotAwaiting Acknowledge = 3
)

// Recover is the decision for completing a failed step after manual
// verification.
type Recover int

const (
	RecoverAllowed     Recover = 0
	RecoverMissing     Recover = 1
	RecoverForeign     Recover = 2
	RecoverDiffers     Recover = 3
	RecoverNotAwaiting Recover = 4
)

/*@
ghost
decreases
pure func OpenSpec(present, finished, schemaOK, workflowOK, fingerprintOK, manual bool) Open {
	return !present ? OpenCreate :
		finished ? (schemaOK ? OpenCreate : OpenRefuseSchema) :
		!schemaOK || !workflowOK ? OpenRefuseForeign :
		!fingerprintOK ? OpenRefuseDiffers :
		manual ? OpenRefuseManual :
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

ghost
decreases
pure func RecoverSpec(present, schemaOK, workflowOK, fingerprintOK, awaiting bool) Recover {
	return !present ? RecoverMissing :
		!schemaOK || !workflowOK ? RecoverForeign :
		!fingerprintOK ? RecoverDiffers :
		!awaiting ? RecoverNotAwaiting :
		RecoverAllowed
}
@*/

// Decide names what Open does with the journal found at the path: present
// says one was read, finished that its status is complete or cancelled, and
// manual that it awaits manual recovery. An unfinished journal resumes only
// for the same schema, workflow and fingerprint and never while it awaits
// manual recovery; a finished one is replaced only when its schema is known.
//
// @ ensures res == OpenSpec(present, finished, schemaOK, workflowOK, fingerprintOK, manual)
// @ ensures res == OpenResume ==> present && !finished && schemaOK && workflowOK && fingerprintOK && !manual
// @ ensures res == OpenCreate ==> !present || (finished && schemaOK)
// @ decreases
func Decide(present, finished, schemaOK, workflowOK, fingerprintOK, manual bool) (res Open) {
	if !present {
		return OpenCreate
	}
	if finished {
		if !schemaOK {
			return OpenRefuseSchema
		}
		return OpenCreate
	}
	if !schemaOK || !workflowOK {
		return OpenRefuseForeign
	}
	if !fingerprintOK {
		return OpenRefuseDiffers
	}
	if manual {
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

// DecideRecover admits completing a failed step only for the journal of this
// schema, workflow and fingerprint whose current step is that failed step
// under manual recovery (awaiting).
//
// @ ensures res == RecoverSpec(present, schemaOK, workflowOK, fingerprintOK, awaiting)
// @ ensures res == RecoverAllowed ==> present && schemaOK && workflowOK && fingerprintOK && awaiting
// @ decreases
func DecideRecover(present, schemaOK, workflowOK, fingerprintOK, awaiting bool) (res Recover) {
	if !present {
		return RecoverMissing
	}
	if !schemaOK || !workflowOK {
		return RecoverForeign
	}
	if !fingerprintOK {
		return RecoverDiffers
	}
	if !awaiting {
		return RecoverNotAwaiting
	}
	return RecoverAllowed
}
