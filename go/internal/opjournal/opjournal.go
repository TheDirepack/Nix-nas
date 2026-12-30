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

// maxJournalBytes is far above any journal, whose texts naslog bounds.
const maxJournalBytes = 16 * 1024 * 1024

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
	raw, err := nascommon.ReadFileLimit(path, maxJournalBytes)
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

// OperationJournal is one workflow's persisted state. Only the methods below
// change it, and they refuse a transition that opjournalrule does not allow.
type OperationJournal struct {
	path  string
	value map[string]any
}

// owned are the fields that only this package writes.
var owned = map[string]bool{
	"schemaVersion": true, "workflow": true, "fingerprint": true, "status": true,
	"steps": true, "currentStep": true, "startedAt": true, "updatedAt": true,
	"completedAt": true, "failedAt": true, "cancelledAt": true, "error": true, "result": true,
}

// Attach wraps a journal that the caller read with LoadJSON, without resuming
// it. The caller has checked that the journal belongs to it.
func Attach(path string, value map[string]any) *OperationJournal {
	return &OperationJournal{path, value}
}

// Document returns the journal as written to disk. The caller must not change it.
func (j *OperationJournal) Document() map[string]any { return j.value }

// SetField records a field of the workflow and persists it. A nil value
// removes the field. The fields of the journal itself are refused.
func (j *OperationJournal) SetField(name string, value any) error {
	if owned[name] {
		return journalErrorf("Field %s belongs to the operation journal: %s", name, j.path)
	}
	if state := j.state(); state == opjournalrule.Unknown || state == opjournalrule.Complete || state == opjournalrule.Cancelled {
		return j.illegal("change")
	}
	if value == nil {
		delete(j.value, name)
	} else {
		j.value[name] = value
	}
	return j.save()
}

// Open starts a journal or resumes an incomplete one with the same workflow
// and fingerprint. A finished journal of a known schema is replaced.
func Open(path, workflow, fingerprint string, metadata map[string]any) (*OperationJournal, error) {
	existing, err := LoadJSON(path)
	if err != nil {
		return nil, err
	}
	now := nowUnix()
	status, _ := existing["status"].(string)
	switch opjournalrule.Decide(
		existing != nil,
		opjournalrule.Parse(status),
		existing != nil && nascommon.EqualsInt(existing["schemaVersion"], SchemaVersion),
		existing != nil && existing["workflow"] == workflow,
		existing != nil && existing["fingerprint"] == fingerprint,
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
	case opjournalrule.OpenRefuseStatus:
		return nil, journalErrorf("Operation journal has an unrecognized status %s: %s", nascommon.Repr(existing["status"]), path)
	case opjournalrule.OpenResume:
		existing["status"] = opjournalrule.Name(opjournalrule.Resuming)
		existing["updatedAt"] = now
		journal := &OperationJournal{path, existing}
		return journal, journal.save()
	}
	if metadata == nil {
		metadata = map[string]any{}
	}
	journal := &OperationJournal{path, map[string]any{
		"schemaVersion": SchemaVersion,
		"workflow":      workflow,
		"fingerprint":   fingerprint,
		"status":        opjournalrule.Name(opjournalrule.Pending),
		"startedAt":     now,
		"updatedAt":     now,
		"metadata":      journalValue(metadata),
		"steps":         map[string]any{},
	}}
	return journal, journal.save()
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
		existing != nil && existing["status"] == opjournalrule.Name(opjournalrule.Manual),
	) {
	case opjournalrule.AcknowledgeMissing:
		return nil, journalErrorf("No operation journal exists: %s", path)
	case opjournalrule.AcknowledgeForeign:
		return nil, journalErrorf("Journal does not belong to %s: %s", workflow, path)
	case opjournalrule.AcknowledgeNotAwaiting:
		return nil, journalErrorf("Journal is not awaiting manual recovery: %s", path)
	case opjournalrule.AcknowledgeAllowed:
	}
	existing["status"] = opjournalrule.Name(opjournalrule.Reconciled)
	existing["recoveryAcknowledgedAt"] = nowUnix()
	existing["recoveryNote"] = journalValue(note)
	journal := &OperationJournal{path, existing}
	return journal, journal.save()
}

// save stamps updatedAt and atomically writes the journal with mode 0600.
func (j *OperationJournal) save() error {
	j.value["updatedAt"] = nowUnix()
	return AtomicWriteJSON(j.path, j.value, 0o600)
}

func (j *OperationJournal) state() opjournalrule.State {
	status, _ := j.value["status"].(string)
	return opjournalrule.Parse(status)
}

func (j *OperationJournal) illegal(what string) error {
	return journalErrorf("Operation journal cannot %s while its status is %s and its step is %s: %s",
		what, nascommon.Repr(j.value["status"]), nascommon.Repr(j.value["currentStep"]), j.path)
}

// admit returns the status that follows event, or an error that names what
// was refused. step is empty for an event of the whole operation.
func (j *OperationJournal) admit(event opjournalrule.Event, step, what string, manual bool) (string, error) {
	current := opjournalrule.CurrentOther
	switch j.value["currentStep"] {
	case nil:
		current = opjournalrule.CurrentNone
	case step:
		current = opjournalrule.CurrentThis
	}
	next, ok := opjournalrule.Next(j.state(), event, current, j.StepComplete(step), manual)
	if !ok {
		return "", j.illegal(what)
	}
	return opjournalrule.Name(next), nil
}

func (j *OperationJournal) record(step string) (map[string]any, error) {
	steps, present := j.value["steps"]
	if !present || steps == nil {
		steps = map[string]any{}
		j.value["steps"] = steps
	}
	stepMap, ok := steps.(map[string]any)
	if !ok {
		return nil, journalErrorf("Operation journal steps is not an object: %s", j.path)
	}
	record, present := stepMap[step]
	if !present {
		record = map[string]any{}
		stepMap[step] = record
	}
	recordMap, ok := record.(map[string]any)
	if !ok {
		return nil, journalErrorf("Operation journal step %s is not an object: %s", step, j.path)
	}
	return recordMap, nil
}

func (j *OperationJournal) lookup(step string) (map[string]any, bool) {
	steps, _ := j.value["steps"].(map[string]any)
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

// StepStarted reports whether step has a record, whatever its outcome.
func (j *OperationJournal) StepStarted(step string) bool {
	_, ok := j.lookup(step)
	return ok
}

// CompletedSteps lists the steps recorded complete.
func (j *OperationJournal) CompletedSteps() []string {
	steps, _ := j.value["steps"].(map[string]any)
	done := []string{}
	for name := range steps {
		if j.StepComplete(name) {
			done = append(done, name)
		}
	}
	return done
}

// StartStep marks step running and persists. Only one step runs at a time.
func (j *OperationJournal) StartStep(step string) error {
	status, err := j.admit(opjournalrule.StepStart, step, "start step "+step, false)
	if err != nil {
		return err
	}
	record, err := j.record(step)
	if err != nil {
		return err
	}
	record["status"] = "running"
	record["startedAt"] = nowUnix()
	delete(record, "error")
	j.value["status"] = status
	j.value["currentStep"] = step
	return j.save()
}

func (j *OperationJournal) recordComplete(step string, result any) error {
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
	return nil
}

// CompleteStep marks the running step complete, storing a non-nil result, and
// persists.
func (j *OperationJournal) CompleteStep(step string, result any) error {
	status, err := j.admit(opjournalrule.StepDone, step, "complete step "+step, false)
	if err != nil {
		return err
	}
	if err := j.recordComplete(step, result); err != nil {
		return err
	}
	j.value["status"] = status
	j.value["currentStep"] = nil
	return j.save()
}

// FailStep marks the running step failed with a sanitized error and persists.
func (j *OperationJournal) FailStep(step, message string, manualRecovery bool) error {
	return j.failStep(opjournalrule.StepFailed, "fail step "+step, step, message, manualRecovery)
}

// LoseStep records that the effect of a completed step is gone and cannot be
// repeated. The operation stops for manual recovery.
func (j *OperationJournal) LoseStep(step, message string) error {
	return j.failStep(opjournalrule.StepLost, "revoke step "+step, step, message, true)
}

func (j *OperationJournal) failStep(event opjournalrule.Event, what, step, message string, manual bool) error {
	status, err := j.admit(event, step, what, manual)
	if err != nil {
		return err
	}
	record, err := j.record(step)
	if err != nil {
		return err
	}
	record["status"] = "failed"
	record["failedAt"] = nowUnix()
	record["error"] = journalValue(message)
	j.value["status"] = status
	j.value["currentStep"] = step
	return j.save()
}

// Fail marks the whole operation failed and persists.
func (j *OperationJournal) Fail(message string, manualRecovery bool) error {
	status, err := j.admit(opjournalrule.Abort, "", "fail", manualRecovery)
	if err != nil {
		return err
	}
	j.value["status"] = status
	j.value["error"] = journalValue(message)
	j.value["failedAt"] = nowUnix()
	return j.save()
}

// Cancel ends the operation without a result and persists. Like a complete
// journal it never resumes, so any password verifier is dropped.
func (j *OperationJournal) Cancel() error {
	status, err := j.admit(opjournalrule.Cancel, "", "be cancelled", false)
	if err != nil {
		return err
	}
	delete(j.value, "passwordVerifier")
	j.value["status"] = status
	j.value["cancelledAt"] = nowUnix()
	j.value["currentStep"] = nil
	return j.save()
}

// Complete marks the operation complete after its last step and persists.
func (j *OperationJournal) Complete(result any) error {
	status, err := j.admit(opjournalrule.Finish, "", "complete", false)
	if err != nil {
		return err
	}
	return j.finish(status, result)
}

// Settle completes an interrupted operation whose published result proves that
// step, the last one, took effect. The caller has checked that evidence.
func (j *OperationJournal) Settle(step string, result any) error {
	status, err := j.admit(opjournalrule.Settle, step, "be settled", false)
	if err != nil {
		return err
	}
	if !j.StepComplete(step) {
		if err := j.recordComplete(step, result); err != nil {
			return err
		}
	}
	return j.finish(status, result)
}

// finish writes the end of an operation. A finished journal never resumes, so
// the fields that only a resume needs are dropped.
func (j *OperationJournal) finish(status string, result any) error {
	delete(j.value, "passwordVerifier")
	delete(j.value, "pendingCompletion")
	j.value["status"] = status
	j.value["completedAt"] = nowUnix()
	j.value["currentStep"] = nil
	if result != nil {
		j.value["result"] = journalValue(result)
	}
	return j.save()
}
