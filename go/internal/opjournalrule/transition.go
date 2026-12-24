package opjournalrule

// State is the status of a journal. Unknown stands for every text that is not
// one of the others, so a damaged status admits nothing.
type State int

const (
	Unknown    State = 0
	Pending    State = 1
	Running    State = 2
	Resuming   State = 3
	Reconciled State = 4
	Failed     State = 5
	Manual     State = 6
	Complete   State = 7
	Cancelled  State = 8
)

// Event is what a workflow reports to its journal.
type Event int

const (
	// StepStart begins a step, also one that is repeated.
	StepStart Event = 0
	// StepDone ends the step that is running.
	StepDone Event = 1
	// StepFailed ends the step that is running without its effect.
	StepFailed Event = 2
	// StepLost reports that the effect of a completed step is gone.
	StepLost Event = 3
	// Abort fails the operation outside of a step.
	Abort Event = 4
	// Finish completes the operation after its last step.
	Finish Event = 5
	// Settle completes an interrupted operation from published evidence.
	Settle Event = 6
	// Cancel ends the operation without a result.
	Cancel Event = 7
)

// Current is the step that the journal names as its current one.
type Current int

const (
	// CurrentNone: no step is running.
	CurrentNone Current = 0
	// CurrentThis: the step of the event is the current one.
	CurrentThis Current = 1
	// CurrentOther: another step is the current one.
	CurrentOther Current = 2
)

/*@
ghost
decreases
pure func FinishedSpec(state State) bool { return state == Complete || state == Cancelled }

// ActiveSpec holds for an unfinished operation that needs no operator.
ghost
decreases
pure func ActiveSpec(state State) bool {
	return state == Pending || state == Running || state == Resuming || state == Reconciled || state == Failed
}

// OpenedSpec holds for an operation that a worker opened and that did not end.
ghost
decreases
pure func OpenedSpec(state State) bool { return state == Pending || state == Running || state == Resuming }

ghost
decreases
pure func NameSpec(state State) string {
	return state == Pending ? "pending" :
		state == Running ? "running" :
		state == Resuming ? "resuming" :
		state == Reconciled ? "reconciled" :
		state == Failed ? "failed" :
		state == Manual ? "manual-recovery-required" :
		state == Complete ? "complete" :
		state == Cancelled ? "cancelled" : ""
}

// LegalSpec: a step starts only when none is running, except that a resumed
// operation repeats the step it was interrupted in; only the running step ends;
// only an operation without an open step finishes.
ghost
decreases
pure func LegalSpec(state State, event Event, current Current, done bool) bool {
	return event == StepStart ? (OpenedSpec(state) && (state != Running || current == CurrentNone)) :
		event == StepDone ? (state == Running && current == CurrentThis) :
		event == StepFailed ? (state == Running && current == CurrentThis) :
		event == StepLost ? (OpenedSpec(state) && done && (state != Running || current == CurrentNone)) :
		event == Abort ? OpenedSpec(state) :
		event == Finish ? ((state == Running || state == Resuming) && current == CurrentNone) :
		event == Settle ? ActiveSpec(state) :
		event == Cancel ? (ActiveSpec(state) || state == Manual) :
		false
}

ghost
decreases
pure func TargetSpec(event Event, manual bool) State {
	return event == StepStart || event == StepDone ? Running :
		event == StepFailed || event == Abort ? (manual ? Manual : Failed) :
		event == StepLost ? Manual :
		event == Finish || event == Settle ? Complete :
		event == Cancel ? Cancelled : Unknown
}
@*/

// active reports an unfinished operation that needs no operator.
//
// @ ensures res == ActiveSpec(state)
// @ decreases
func active(state State) (res bool) {
	return state == Pending || state == Running || state == Resuming || state == Reconciled || state == Failed
}

// Parse reads the status text of a journal.
//
// @ ensures res != Unknown ==> NameSpec(res) == name
// @ ensures res == Unknown ==> forall s State :: { NameSpec(s) } Pending <= s && s <= Cancelled ==> NameSpec(s) != name
// @ decreases
func Parse(name string) (res State) {
	switch name {
	case "pending":
		return Pending
	case "running":
		return Running
	case "resuming":
		return Resuming
	case "reconciled":
		return Reconciled
	case "failed":
		return Failed
	case "manual-recovery-required":
		return Manual
	case "complete":
		return Complete
	case "cancelled":
		return Cancelled
	}
	return Unknown
}

// Name is the status text of a state; Unknown has none.
//
// @ ensures res == NameSpec(state)
// @ decreases
func Name(state State) (res string) {
	switch state {
	case Pending:
		return "pending"
	case Running:
		return "running"
	case Resuming:
		return "resuming"
	case Reconciled:
		return "reconciled"
	case Failed:
		return "failed"
	case Manual:
		return "manual-recovery-required"
	case Complete:
		return "complete"
	case Cancelled:
		return "cancelled"
	case Unknown:
	}
	return ""
}

// Next decides whether event is legal and which state follows. current is the
// journal's current step seen from the step of the event, done that this step
// is recorded complete, and manual that a failure needs an operator. A refused
// event leaves the state as it is.
//
// @ ensures ok == LegalSpec(state, event, current, done)
// @ ensures ok ==> next == TargetSpec(event, manual) && next != Unknown
// @ ensures !ok ==> next == state
// @ ensures ok ==> state != Unknown && !FinishedSpec(state)
// @ ensures ok && state == Manual ==> next == Cancelled
// @ ensures ok && state != Running && state != Resuming && event != Settle ==> next != Complete
// @ decreases
func Next(state State, event Event, current Current, done, manual bool) (next State, ok bool) {
	opened := state == Pending || state == Running || state == Resuming
	idle := state != Running || current == CurrentNone
	failure := Failed
	if manual {
		failure = Manual
	}
	switch event {
	case StepStart:
		if opened && idle {
			return Running, true
		}
	case StepDone:
		if state == Running && current == CurrentThis {
			return Running, true
		}
	case StepFailed:
		if state == Running && current == CurrentThis {
			return failure, true
		}
	case StepLost:
		if opened && done && idle {
			return Manual, true
		}
	case Abort:
		if opened {
			return failure, true
		}
	case Finish:
		if (state == Running || state == Resuming) && current == CurrentNone {
			return Complete, true
		}
	case Settle:
		if active(state) {
			return Complete, true
		}
	case Cancel:
		if active(state) || state == Manual {
			return Cancelled, true
		}
	}
	return state, false
}
