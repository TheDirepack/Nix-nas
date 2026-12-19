// Package opjournal persists resumable multi-step operation state as atomic
// JSON files.
package opjournal

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournalrule"
)

// SchemaVersion is the only journal schema this package reads or replaces.
const SchemaVersion = 1

// JournalError reports an unusable, foreign or unrecoverable journal.
type JournalError struct{ Msg string }

// Error returns the message.
func (e *JournalError) Error() string { return e.Msg }

func journalErrorf(format string, args ...any) error {
	return &JournalError{Msg: fmt.Sprintf(format, args...)}
}

var nowUnix = func() int64 { return time.Now().Unix() }

// AtomicWriteJSON writes value as indented, key-sorted JSON with a trailing
// newline to path: parents are created, the data is fsynced in a temporary
// sibling that is chmodded to mode and renamed over path, then the directory
// is fsynced. The temporary file is removed on any failure before the rename.
func AtomicWriteJSON(path string, value any, mode os.FileMode) (err error) {
	encoded, err := nascommon.MarshalIndentJSON(value)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := file.Name()
	replaced := false
	defer func() {
		if !replaced {
			_ = file.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err := file.Write(encoded); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	replaced = true
	return nascommon.FsyncDirectory(dir)
}

// LoadJSON reads a journal object. A missing file yields (nil, nil); an
// unreadable, malformed or non-object file is a *JournalError.
func LoadJSON(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- caller selects the local operation journal
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !utf8.Valid(raw) {
		return nil, journalErrorf("Invalid operation journal: %s", path)
	}
	value, err := nascommon.JSONLoads(string(raw))
	if err != nil {
		return nil, journalErrorf("Invalid operation journal: %s", path)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, journalErrorf("Operation journal is not a JSON object: %s", path)
	}
	return object, nil
}

// journalValue bounds data and redacts secret-like nested fields before
// persistence.
func journalValue(value any) any { return naslog.Sanitize(value) }

// OperationJournal is one workflow's persisted state. Value is the JSON
// object as written to Path.
type OperationJournal struct {
	Path  string
	Value map[string]any
}

func isFinished(status any) bool { return status == "complete" || status == "cancelled" }

// Open starts a journal or resumes an incomplete one with the same workflow
// and fingerprint. A finished journal of a known schema is replaced.
func Open(path, workflow, fingerprint string, metadata map[string]any) (*OperationJournal, error) {
	existing, err := LoadJSON(path)
	if err != nil {
		return nil, err
	}
	now := nowUnix()
	switch opjournalrule.Decide(
		existing != nil,
		existing != nil && isFinished(existing["status"]),
		existing != nil && nascommon.EqualsInt(existing["schemaVersion"], SchemaVersion),
		existing != nil && existing["workflow"] == workflow,
		existing != nil && existing["fingerprint"] == fingerprint,
		existing != nil && existing["status"] == "manual-recovery-required",
	) {
	case opjournalrule.OpenCreate:
	case opjournalrule.OpenRefuseSchema:
		return nil, journalErrorf("Refusing to replace %s: unsupported journal schemaVersion %s",
			path, nascommon.Repr(existing["schemaVersion"]))
	case opjournalrule.OpenRefuseForeign:
		return nil, journalErrorf("Another operation requires reconciliation: %s", path)
	case opjournalrule.OpenRefuseDiffers:
		return nil, journalErrorf("A different %s operation is incomplete; reconcile %s before retrying and do not delete it", workflow, path)
	case opjournalrule.OpenRefuseManual:
		return nil, journalErrorf("%s requires explicit recovery acknowledgement before it can resume: %s", workflow, path)
	case opjournalrule.OpenResume:
		existing["status"] = "resuming"
		existing["updatedAt"] = now
		journal := &OperationJournal{path, existing}
		return journal, journal.Save()
	}
	if metadata == nil {
		metadata = map[string]any{}
	}
	journal := &OperationJournal{path, map[string]any{
		"schemaVersion": SchemaVersion,
		"workflow":      workflow,
		"fingerprint":   fingerprint,
		"status":        "pending",
		"startedAt":     now,
		"updatedAt":     now,
		"metadata":      journalValue(metadata),
		"steps":         map[string]any{},
	}}
	return journal, journal.Save()
}

// AcknowledgeManualRecovery marks a manual-recovery-required journal of the
// workflow as reconciled and records note.
func AcknowledgeManualRecovery(path, workflow, note string) (*OperationJournal, error) {
	existing, err := LoadJSON(path)
	if err != nil {
		return nil, err
	}
	switch opjournalrule.DecideAcknowledge(
		existing != nil,
		existing != nil && nascommon.EqualsInt(existing["schemaVersion"], SchemaVersion),
		existing != nil && existing["workflow"] == workflow,
		existing != nil && existing["status"] == "manual-recovery-required",
	) {
	case opjournalrule.AcknowledgeMissing:
		return nil, journalErrorf("No operation journal exists: %s", path)
	case opjournalrule.AcknowledgeForeign:
		return nil, journalErrorf("Journal does not belong to %s: %s", workflow, path)
	case opjournalrule.AcknowledgeNotAwaiting:
		return nil, journalErrorf("Journal is not awaiting manual recovery: %s", path)
	case opjournalrule.AcknowledgeAllowed:
	}
	existing["status"] = "reconciled"
	existing["recoveryAcknowledgedAt"] = nowUnix()
	existing["recoveryNote"] = journalValue(note)
	journal := &OperationJournal{path, existing}
	return journal, journal.Save()
}

// CompleteVerifiedRecoveryStep marks the failed step of a
// manual-recovery-required journal complete after the operator verified it.
// A non-empty replacementFingerprint replaces the journal's fingerprint.
func CompleteVerifiedRecoveryStep(path, workflow, fingerprint, step string, result any, replacementFingerprint string) (*OperationJournal, error) {
	existing, err := LoadJSON(path)
	if err != nil {
		return nil, err
	}
	steps, _ := existing["steps"].(map[string]any)
	record, isRecord := steps[step].(map[string]any)
	switch opjournalrule.DecideRecover(
		existing != nil,
		existing != nil && nascommon.EqualsInt(existing["schemaVersion"], SchemaVersion),
		existing != nil && existing["workflow"] == workflow,
		existing != nil && existing["fingerprint"] == fingerprint,
		existing != nil && existing["status"] == "manual-recovery-required" && existing["currentStep"] == step &&
			isRecord && record["status"] == "failed",
	) {
	case opjournalrule.RecoverMissing:
		return nil, journalErrorf("No operation journal exists: %s", path)
	case opjournalrule.RecoverForeign:
		return nil, journalErrorf("Another operation requires reconciliation: %s", path)
	case opjournalrule.RecoverDiffers:
		return nil, journalErrorf("A different %s operation is incomplete; reconcile %s before retrying and do not delete it", workflow, path)
	case opjournalrule.RecoverNotAwaiting:
		return nil, journalErrorf("%s is not awaiting verified recovery of %s: %s", workflow, step, path)
	case opjournalrule.RecoverAllowed:
	}
	now := nowUnix()
	record["status"] = "complete"
	record["completedAt"] = now
	record["result"] = journalValue(result)
	delete(record, "error")
	existing["currentStep"] = nil
	existing["status"] = "reconciled"
	if replacementFingerprint != "" {
		existing["fingerprint"] = replacementFingerprint
	}
	existing["verifiedRecoveryAt"] = now
	journal := &OperationJournal{path, existing}
	return journal, journal.Save()
}

// Save stamps updatedAt and atomically writes the journal with mode 0600.
func (j *OperationJournal) Save() error {
	j.Value["updatedAt"] = nowUnix()
	return AtomicWriteJSON(j.Path, j.Value, 0o600)
}

func (j *OperationJournal) record(step string) (map[string]any, error) {
	steps, present := j.Value["steps"]
	if !present || steps == nil {
		steps = map[string]any{}
		j.Value["steps"] = steps
	}
	stepMap, ok := steps.(map[string]any)
	if !ok {
		return nil, journalErrorf("Operation journal steps is not an object: %s", j.Path)
	}
	record, present := stepMap[step]
	if !present {
		record = map[string]any{}
		stepMap[step] = record
	}
	recordMap, ok := record.(map[string]any)
	if !ok {
		return nil, journalErrorf("Operation journal step %s is not an object: %s", step, j.Path)
	}
	return recordMap, nil
}

func (j *OperationJournal) lookup(step string) (map[string]any, bool) {
	steps, _ := j.Value["steps"].(map[string]any)
	record, ok := steps[step].(map[string]any)
	return record, ok
}

// StepComplete reports whether step finished.
func (j *OperationJournal) StepComplete(step string) bool {
	record, ok := j.lookup(step)
	return ok && record["status"] == "complete"
}

// Result returns the stored result of step, or nil.
func (j *OperationJournal) Result(step string) any {
	record, _ := j.lookup(step)
	return record["result"]
}

// StartStep marks step running and persists.
func (j *OperationJournal) StartStep(step string) error {
	record, err := j.record(step)
	if err != nil {
		return err
	}
	record["status"] = "running"
	record["startedAt"] = nowUnix()
	delete(record, "error")
	j.Value["status"] = "running"
	j.Value["currentStep"] = step
	return j.Save()
}

// CompleteStep marks step complete, storing a non-nil result, and persists.
func (j *OperationJournal) CompleteStep(step string, result any) error {
	record, err := j.record(step)
	if err != nil {
		return err
	}
	record["status"] = "complete"
	record["completedAt"] = nowUnix()
	if result != nil {
		record["result"] = journalValue(result)
	}
	delete(record, "error")
	j.Value["currentStep"] = nil
	return j.Save()
}

func failureStatus(manualRecovery bool) string {
	if manualRecovery {
		return "manual-recovery-required"
	}
	return "failed"
}

// FailStep marks step failed with a sanitized error and persists.
func (j *OperationJournal) FailStep(step, message string, manualRecovery bool) error {
	record, err := j.record(step)
	if err != nil {
		return err
	}
	record["status"] = "failed"
	record["failedAt"] = nowUnix()
	record["error"] = journalValue(message)
	j.Value["status"] = failureStatus(manualRecovery)
	j.Value["currentStep"] = step
	return j.Save()
}

// Fail marks the whole operation failed and persists.
func (j *OperationJournal) Fail(message string, manualRecovery bool) error {
	j.Value["status"] = failureStatus(manualRecovery)
	j.Value["error"] = journalValue(message)
	j.Value["failedAt"] = nowUnix()
	return j.Save()
}

// Complete marks the operation complete and persists. A finished journal
// never resumes, so any password verifier is dropped.
func (j *OperationJournal) Complete(result any) error {
	delete(j.Value, "passwordVerifier")
	j.Value["status"] = "complete"
	j.Value["completedAt"] = nowUnix()
	j.Value["currentStep"] = nil
	if result != nil {
		j.Value["result"] = journalValue(result)
	}
	return j.Save()
}
