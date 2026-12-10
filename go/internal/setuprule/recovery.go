package setuprule

// JournalPosition is where an unfinished first run stopped. Mutation is the
// recorded storage intent: "create", "reuse", or empty when none was recorded.
type JournalPosition struct {
	FirstRun bool
	Status   string
	Step     string
	Mutation string
}

// StorageInterrupted reports a run that stopped inside the storage mutation,
// so the disks may hold a partly created pool. Such a run never resumes
// without an acknowledged recovery.
//
// @ ensures res ==> p.FirstRun && p.Step == "storage"
// @ ensures p.FirstRun && p.Step == "storage" && p.Status == "running" ==> res
// @ ensures p.FirstRun && p.Step == "storage" && p.Status == "manual-recovery-required" ==> res == (p.Mutation != "")
// @ decreases
func (p JournalPosition) StorageInterrupted() (res bool) {
	if !p.FirstRun || p.Step != "storage" {
		return false
	}
	return p.Status == "running" || (p.Status == "manual-recovery-required" && p.Mutation != "")
}

// StorageRecoveryPending reports a stopped storage step that recorded no
// mutation; it may resume once the finished storage is verified.
//
// @ ensures res ==> p.FirstRun && p.Step == "storage" && p.Mutation == "" && p.Status == "manual-recovery-required"
// @ decreases
func (p JournalPosition) StorageRecoveryPending() (res bool) {
	return p.FirstRun && p.Status == "manual-recovery-required" && p.Step == "storage" && p.Mutation == ""
}

// Blocked reports that a worker must refuse the journal until an operator
// acknowledges recovery. storageVerified is whether the storage was probed and
// found complete.
//
// @ ensures p.Status == "manual-recovery-required" && !res ==> storageVerified && p.FirstRun && p.Step == "storage" && p.Mutation == ""
// @ ensures p.FirstRun && p.Step == "storage" && p.Status == "running" ==> res
// @ decreases
func (p JournalPosition) Blocked(storageVerified bool) (res bool) {
	if p.StorageInterrupted() {
		return true
	}
	if p.Status != "manual-recovery-required" {
		return false
	}
	return !(p.StorageRecoveryPending() && storageVerified)
}
