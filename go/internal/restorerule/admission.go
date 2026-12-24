package restorerule

// Admission says whether a verified bundle may replace the state of this host.
type Admission int

const (
	Restore Admission = iota
	// WrongHost: the confirmation or the bundle names another host.
	WrongHost
	// Incomplete: the bundle lacks authorities and nobody accepted that.
	Incomplete
	// SensitiveUnconfirmed: the bundle holds secrets and nobody asked for them.
	SensitiveUnconfirmed
)

// Admit decides on the confirmations of the operator. host is this host,
// confirmed what the operator typed and origin the host that wrote the bundle.
//
// @ ensures res == Restore ==> confirmed == host && origin == host && (complete || allowPartial) && (!sensitive || includeSensitive)
// @ ensures confirmed == host && origin == host && (complete || allowPartial) && (!sensitive || includeSensitive) ==> res == Restore
// @ decreases
func Admit(host, confirmed, origin string, complete, allowPartial, sensitive, includeSensitive bool) (res Admission) {
	switch {
	case confirmed != host || origin != host:
		return WrongHost
	case !complete && !allowPartial:
		return Incomplete
	case sensitive && !includeSensitive:
		return SensitiveUnconfirmed
	}
	return Restore
}

// The phases of a restore, as its journal records them.
const (
	PhasePreparing         = "preparing"
	PhaseCapturingRollback = "capturing-rollback"
	PhaseRollbackCaptured  = "rollback-captured"
	PhaseQuiescing         = "quiescing"
	PhaseQuiesced          = "quiesced"
	PhaseStateApplied      = "state-applied"
	PhaseCommitted         = "committed"
	PhaseSkipped           = "skipped-unchanged"
	PhaseFailed            = "failed"
	PhaseFailedBeforeApply = "failed-before-apply"
	PhaseRollingBack       = "rolling-back"
	PhaseRolledBack        = "failed-rolled-back"
	PhaseManual            = "manual-recovery-required"
	PhaseAcknowledged      = "recovery-acknowledged"
)

/*@
// SettledSpec lists the phases that leave nothing to recover. Nothing on the
// appliance changes before the writers are stopped.
ghost
decreases
pure func SettledSpec(phase string) bool {
	return phase == PhasePreparing || phase == PhaseCapturingRollback || phase == PhaseRollbackCaptured ||
		phase == PhaseCommitted || phase == PhaseSkipped || phase == PhaseFailed ||
		phase == PhaseFailedBeforeApply || phase == PhaseRolledBack || phase == PhaseAcknowledged
}
@*/

// Settled reports whether a new restore may start after a journal in phase. An
// interrupted change, a failed rollback and any unknown text need an operator:
// their rollback bundle must stay and no new restore may replace the journal.
//
// @ ensures res == SettledSpec(phase)
// @ ensures phase == PhaseQuiescing || phase == PhaseQuiesced || phase == PhaseStateApplied || phase == PhaseRollingBack || phase == PhaseManual ==> !res
// @ decreases
func Settled(phase string) (res bool) {
	switch phase {
	case PhasePreparing, PhaseCapturingRollback, PhaseRollbackCaptured, PhaseCommitted, PhaseSkipped,
		PhaseFailed, PhaseFailedBeforeApply, PhaseRolledBack, PhaseAcknowledged:
		return true
	}
	return false
}
