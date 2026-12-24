package applyrule

// States of a guard after the armed and the claimed one.
const (
	RollbackCompleted = "completed"
	RollbackFailed    = "failed"
	RollbackCancelled = "cancelled"
	RollbackCollected = "collected"
)

// GuardFault is the first reason a guard refuses a transition.
type GuardFault int

const (
	GuardOK GuardFault = iota
	// FaultState: the recorded state does not allow the transition.
	FaultState
	// FaultServiceActive and FaultServiceFailed: the rollback runs or ran.
	FaultServiceActive
	FaultServiceFailed
	// FaultTimer: another timer of this guard exists.
	FaultTimer
)

// Superseded reports a timer that belongs to an earlier arming of the guard.
//
// @ ensures res == (expected != "" && expected != armedAt)
// @ decreases
func Superseded(expected, armedAt string) (res bool) {
	return expected != "" && expected != armedAt
}

// ArmGuard admits a new guard only when no earlier one can still act and its outcome
// is collected. orphaned says that the earlier arming ended before its timer.
//
// @ ensures res == GuardOK ==> !recorded || state == RollbackCancelled || state == RollbackCollected || (state == RollbackArmed && orphaned)
// @ ensures res == GuardOK ==> !serviceActive && !serviceFailed && !timer
// @ ensures res == FaultState ==> recorded
// @ decreases
func ArmGuard(recorded bool, state string, orphaned, serviceActive, serviceFailed, timer bool) (res GuardFault) {
	if recorded && state != RollbackCancelled && state != RollbackCollected && (state != RollbackArmed || !orphaned) {
		return FaultState
	}
	if serviceActive {
		return FaultServiceActive
	}
	if serviceFailed {
		return FaultServiceFailed
	}
	if timer {
		return FaultTimer
	}
	return GuardOK
}

// CancelGuard admits the confirmation of a change only while its rollback is armed
// and neither runs nor failed.
//
// @ ensures (res == GuardOK) == (state == RollbackArmed && !serviceActive && !serviceFailed)
// @ ensures (res == FaultServiceFailed) == (state == RollbackArmed && !serviceActive && serviceFailed)
// @ decreases
func CancelGuard(state string, serviceActive, serviceFailed bool) (res GuardFault) {
	if state != RollbackArmed {
		return FaultState
	}
	if serviceActive {
		return FaultServiceActive
	}
	if serviceFailed {
		return FaultServiceFailed
	}
	return GuardOK
}

// CollectGuard admits the removal of a guard that can no longer act.
//
// @ ensures res == GuardOK ==> state == RollbackCancelled || state == RollbackCompleted || state == RollbackFailed || (state == RollbackArmed && orphaned)
// @ ensures res == GuardOK ==> !serviceActive
// @ decreases
func CollectGuard(state string, orphaned, serviceActive bool) (res GuardFault) {
	if state != RollbackCancelled && state != RollbackCompleted && state != RollbackFailed && (state != RollbackArmed || !orphaned) {
		return FaultState
	}
	if serviceActive {
		return FaultServiceActive
	}
	return GuardOK
}

// Conditions of an armed guard.
const (
	OwnerUnknown     = "apply-owner-unknown"
	ServicePresent   = "rollback-service-present"
	Orphaned         = "orphaned-before-timer"
	DeadlineExceeded = "deadline-exceeded"
	WithinBudget     = "apply-within-budget"
	TimerArmed       = "timer-armed"
	TimerUnconfirmed = "timer-unconfirmed"
)

// Armed holds what is known about an armed guard.
type Armed struct {
	// OwnerUnknown: an apply runs, but not which one.
	OwnerUnknown bool
	// ApplyLive: the apply that armed the guard still runs.
	ApplyLive bool
	// TimerPending: the record does not yet confirm the start of the timer.
	TimerPending                bool
	TimerActive, TimerAbsent    bool
	ServiceBusy, ServiceAbsent  bool
	BudgetValid, DeadlinePassed bool
}

// GuardCondition names the state of an armed guard. Only an orphaned one may be
// replaced or collected: its rollback can never fire, and no apply waits for it.
//
// @ ensures res == Orphaned ==> f.TimerPending && f.TimerAbsent && f.ServiceAbsent && !f.ServiceBusy
// @ ensures res == Orphaned ==> !f.ApplyLive && !f.OwnerUnknown
// @ ensures res == WithinBudget ==> f.ApplyLive && f.TimerActive && f.BudgetValid && !f.DeadlinePassed
// @ ensures res == TimerArmed ==> f.TimerActive
// @ decreases
func GuardCondition(f Armed) (res string) {
	switch {
	case f.OwnerUnknown:
		return OwnerUnknown
	case f.ServiceBusy:
		return ServicePresent
	case f.TimerPending && f.TimerAbsent && f.ServiceAbsent && !f.ApplyLive:
		return Orphaned
	case f.BudgetValid && f.DeadlinePassed:
		return DeadlineExceeded
	case f.BudgetValid && f.ApplyLive && f.TimerActive:
		return WithinBudget
	case f.TimerActive:
		return TimerArmed
	default:
		return TimerUnconfirmed
	}
}
