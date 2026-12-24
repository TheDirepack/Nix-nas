package setuprule

// JournalPosition is where an unfinished first run stopped.
type JournalPosition struct {
	FirstRun bool
	Status   string
	Step     string
}

// StorageInterrupted reports a run that stopped inside the storage mutation,
// so the disks may hold a partly created pool. Such a run never resumes
// without an acknowledged recovery.
//
// @ ensures res == (p.FirstRun && p.Step == "storage" && (p.Status == "running" || p.Status == "manual-recovery-required"))
// @ decreases
func (p JournalPosition) StorageInterrupted() (res bool) {
	return p.FirstRun && p.Step == "storage" && (p.Status == "running" || p.Status == "manual-recovery-required")
}

// Blocked reports that a worker must refuse the journal until an operator
// acknowledges recovery.
//
// @ ensures p.Status == "manual-recovery-required" ==> res
// @ ensures p.FirstRun && p.Step == "storage" && p.Status == "running" ==> res
// @ decreases
func (p JournalPosition) Blocked() (res bool) {
	return p.StorageInterrupted() || p.Status == "manual-recovery-required"
}
