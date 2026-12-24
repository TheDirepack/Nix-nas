package nasstate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
)

// journalRecord is the restore journal. Unknown fields make the journal
// unrecognized, which blocks restore and pruning until inspected.
type journalRecord struct {
	SchemaVersion          int             `json:"schemaVersion"`
	Workflow               string          `json:"workflow"`
	Status                 string          `json:"status"`
	UpdatedAt              int64           `json:"updatedAt"`
	RestoreID              *RestoreID      `json:"restoreId,omitempty"`
	Bundle                 *string         `json:"bundle,omitempty"`
	StartedAt              *int64          `json:"startedAt,omitempty"`
	CompletedAt            *int64          `json:"completedAt,omitempty"`
	ExpandedBytes          *int64          `json:"expandedBytes,omitempty"`
	RollbackBundle         *string         `json:"rollbackBundle,omitempty"`
	UnitSnapshot           map[string]bool `json:"unitSnapshot,omitempty"`
	Errors                 []string        `json:"errors,omitempty"`
	Outcome                *outcome.Result `json:"outcome,omitempty"`
	PrimaryError           *string         `json:"primaryError,omitempty"`
	RollbackError          *string         `json:"rollbackError,omitempty"`
	RecoveryAcknowledgedAt *int64          `json:"recoveryAcknowledgedAt,omitempty"`
	Evidence               *string         `json:"evidence,omitempty"`
}

var restoreTerminalStatuses = map[string]bool{
	// Nothing on the appliance changes before the writers are stopped.
	"preparing": true, "capturing-rollback": true, "rollback-captured": true,
	"failed": true, "failed-before-apply": true, "failed-rolled-back": true, "skipped-unchanged": true,
	"committed": true, "recovery-acknowledged": true,
}

// loadRestoreJournal returns the stored record; a missing journal is the
// zero record.
func (m *Manager) loadRestoreJournal() (journalRecord, error) {
	raw, err := os.ReadFile(m.cfg.RestoreJournal)
	if errors.Is(err, fs.ErrNotExist) {
		return journalRecord{}, nil
	}
	unrecognized := func(cause error) (journalRecord, error) {
		return journalRecord{}, causedErrorf(cause, "Unrecognized restore journal; preserve and inspect %s", m.cfg.RestoreJournal)
	}
	if err != nil {
		return unrecognized(err)
	}
	var record journalRecord
	if err := decodeStrict(raw, &record); err != nil {
		return unrecognized(err)
	}
	if record.SchemaVersion != 1 || record.Workflow != "state-restore" || record.Status == "" {
		return unrecognized(nil)
	}
	return record, nil
}

// unresolved treats unknown and interrupted phases as unresolved: they
// cannot prove compensation completed.
func (r journalRecord) unresolved() bool {
	return r.Status != "" && !restoreTerminalStatuses[r.Status]
}

func (m *Manager) requireResolvedRestore() error {
	record, err := m.loadRestoreJournal()
	if err != nil {
		return err
	}
	if record.unresolved() {
		return stateErrorf("Unresolved state restore; inspect %s, recover and use acknowledge-recovery", m.cfg.RestoreJournal)
	}
	return nil
}

func (m *Manager) restoreJournalUpdate(status string, apply func(*journalRecord)) error {
	record, err := m.loadRestoreJournal()
	if err != nil {
		return err
	}
	if status == "preparing" {
		if record.unresolved() {
			return stateErrorf("Unresolved state restore; inspect %s, recover and use acknowledge-recovery", m.cfg.RestoreJournal)
		}
		record = journalRecord{}
	}
	record.SchemaVersion, record.Workflow, record.Status = 1, "state-restore", status
	record.UpdatedAt = m.now().Unix()
	if apply != nil {
		apply(&record)
	}
	return opjournal.AtomicWriteJSON(m.cfg.RestoreJournal, record, 0o600)
}

func (m *Manager) journal(status string, apply func(*journalRecord)) error {
	return m.fn.journalUpdate(status, apply)
}

// AckResult reports an acknowledged recovery.
type AckResult struct {
	OK       bool      `json:"ok"`
	Restore  RestoreID `json:"restoreId"`
	Evidence string    `json:"evidence"`
}

func (m *Manager) acknowledgeRestoreRecovery(restoreID, confirmHost string) (AckResult, error) {
	if err := m.requireRoot(); err != nil {
		return AckResult{}, err
	}
	id, err := NewRestoreID(restoreID)
	if err != nil {
		return AckResult{}, err
	}
	previous, err := m.loadRestoreJournal()
	if err != nil {
		return AckResult{}, err
	}
	host, err := m.hostname()
	if err != nil {
		return AckResult{}, err
	}
	if !previous.unresolved() || previous.RestoreID == nil || *previous.RestoreID != id || confirmHost != host {
		return AckResult{}, stateErrorf("Recovery acknowledgement requires the unresolved restore ID and current hostname")
	}
	journalDir := filepath.Dir(m.cfg.RestoreJournal)
	evidence := filepath.Join(journalDir, "restore-recovery", id.String()+".json")
	// Persist the archive and its new directory entry before releasing recovery protection.
	if err := opjournal.AtomicWriteJSON(evidence, previous, 0o600); err != nil {
		return AckResult{}, err
	}
	if err := m.fn.syncDirectory(journalDir); err != nil {
		return AckResult{}, err
	}
	now := m.now().Unix()
	if err := m.journal("recovery-acknowledged", func(r *journalRecord) {
		r.RecoveryAcknowledgedAt, r.Evidence = &now, &evidence
	}); err != nil {
		return AckResult{}, err
	}
	return AckResult{true, id, evidence}, nil
}
