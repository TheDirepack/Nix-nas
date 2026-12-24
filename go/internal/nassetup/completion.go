package nassetup

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

// stateStatus is the part of the completion state the status path reads.
type stateStatus struct {
	Status      string `json:"status"`
	PlanDigest  string `json:"planDigest"`
	CompletedAt *int64 `json:"completedAt"`
}

// readStateStatus returns nil for an absent state file.
func (s *Setup) readStateStatus() (*stateStatus, error) {
	raw, err := os.ReadFile(s.Cfg.StatePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("Unreadable setup state: " + s.Cfg.StatePath)
	}
	var state stateStatus
	if err := decodeLenient(raw, &state); err != nil {
		return nil, errors.New("Invalid setup state: " + s.Cfg.StatePath)
	}
	return &state, nil
}

// completedSetupReport returns the persisted completed state. Only an absent
// state file means setup has not completed: unreadable or corrupt state is
// fatal because treating it as absent would restart setup over an
// initialized system and rewrite its authority.
func (s *Setup) completedSetupReport() (*setupReport, error) {
	raw, err := os.ReadFile(s.Cfg.StatePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, setupErrorf("Setup state %s is unreadable: %v", s.Cfg.StatePath, err)
	}
	var status stateStatus
	if err := decodeLenient(raw, &status); err != nil {
		return nil, setupErrorf("Setup state %s is corrupt: %v", s.Cfg.StatePath, err)
	}
	if status.Status != "complete" {
		return nil, setupErrorf("Setup state %s has unsupported status %q", s.Cfg.StatePath, status.Status)
	}
	var report setupReport
	if err := decodeLenient(raw, &report); err != nil {
		return nil, setupErrorf("Setup state %s is corrupt: %v", s.Cfg.StatePath, err)
	}
	return &report, nil
}

// planDigestOf reads the plan digest of a journal record; an absent or malformed
// one is empty, which matches no plan.
func planDigestOf(record any) string {
	fields, _ := record.(map[string]any)
	digest, _ := fields["planDigest"].(string)
	return digest
}

func (s *Setup) completionFromJournal() (*setupReport, error) {
	view, raw, err := s.loadJournal()
	if err != nil || view == nil {
		return nil, err
	}
	journal := opjournal.Attach(s.Cfg.JournalPath, raw)
	pending, hasPending := raw["pendingCompletion"]
	final := journal.StepComplete(firststartrule.StepFinal)
	var evidence any
	switch firststartrule.FindEvidence(view.state(), view.firstStart(), final, hasPending, view.atFinal()) {
	case firststartrule.NoEvidence:
		return nil, nil
	case firststartrule.EvidenceForeign:
		return nil, setupErrorf("Setup completion evidence belongs to another operation; recover it explicitly")
	case firststartrule.EvidenceUnproved:
		return nil, setupErrorf("Completed first-start journal lacks a final-state checkpoint; recover it explicitly")
	case firststartrule.EvidenceStopped:
		return nil, setupErrorf("First-start completion stopped at %q; acknowledge manual recovery before retrying", view.Status)
	case firststartrule.EvidenceEarly:
		return nil, setupErrorf("First-start completion stopped before final-state; acknowledge manual recovery before retrying")
	case firststartrule.EvidenceResult:
		evidence = raw["result"]
	case firststartrule.EvidenceStep:
		evidence = journal.Result(firststartrule.StepFinal)
	case firststartrule.EvidencePending:
		evidence = pending
	}
	if value, ok := evidence.(map[string]any); ok {
		if redacted, _ := value["identityRuntimeToken"].(string); redacted == naslog.Redacted {
			// The journal redacts the report field by name. Its own step
			// records only whether installation succeeded, never the token.
			tokenStep, _ := journal.Result(firststartrule.StepToken).(map[string]any)
			if installed, ok := tokenStep["installed"].(bool); ok && journal.StepComplete(firststartrule.StepToken) {
				value = maps.Clone(value)
				value["identityRuntimeToken"] = tokensInstalled{Installed: installed}
				evidence = value
			}
		}
	}
	encoded, err := json.Marshal(evidence)
	var report setupReport
	if err != nil || decodeLenient(encoded, &report) != nil ||
		report.SchemaVersion != setupconfig.SchemaVersion || report.PlanDigest.String() == "" || report.CompletedAt <= 0 ||
		report.Status != "complete" {
		return nil, setupErrorf("Completed first-start journal does not contain a usable completion report; recover it explicitly")
	}
	digest := planDigestOf(raw["metadata"])
	if digest != report.PlanDigest.String() {
		return nil, setupErrorf("Completed first-start journal contains conflicting plan evidence; recover it explicitly")
	}
	if final {
		if planDigestOf(journal.Result(firststartrule.StepFinal)) != digest {
			return nil, setupErrorf("Completed first-start journal contains conflicting final-state evidence; recover it explicitly")
		}
	}
	return &report, nil
}

// finishInterruptedSetupJournal finishes the journal left open when the
// process died after the final state write. Refusing would wedge setup and
// re-running it would rewrite initialized state.
func (s *Setup) finishInterruptedSetupJournal(report *setupReport) error {
	view, raw, err := s.loadJournal()
	if err != nil {
		return setupErrorf("%s", err.Error())
	}
	if view == nil {
		return nil
	}
	journal := opjournal.Attach(s.Cfg.JournalPath, raw)
	plan := report.PlanDigest.String()
	switch firststartrule.Settle(view.state(), view.firstStart(), planDigestOf(raw["metadata"]) == plan, planDigestOf(raw["result"]) == plan,
		journal.StepComplete(firststartrule.StepFinal), planDigestOf(raw["pendingCompletion"]) == plan, view.atFinal()) {
	case firststartrule.SettleDone:
		return nil
	case firststartrule.SettleNow:
		// The code after the switch ends the journal.
	case firststartrule.SettleForeign:
		return setupErrorf("Setup state is complete but %s belongs to another operation; reconcile it", s.Cfg.JournalPath)
	case firststartrule.SettleDiffers:
		return setupErrorf("First-start journal does not match the completed setup report; inspect the journal and recover explicitly")
	case firststartrule.SettleStopped:
		return setupErrorf("Setup state is complete but %s stopped at %q; acknowledge manual recovery before retrying", s.Cfg.JournalPath, view.Status)
	case firststartrule.SettleUnproved:
		return setupErrorf("Acknowledged journal does not match the completed setup report; inspect the journal and recover explicitly")
	}
	value, err := toAny(report)
	if err != nil {
		return err
	}
	// The published completion report is the authority for the window between
	// the state write and the final-state record.
	return journal.Settle(firststartrule.StepFinal, value)
}

// rejectCompletedFirstStart refuses to initialize an appliance again. Both
// durable authorities are checked: the final state can be missing after a
// crash while the journal is already complete, or the state can be published
// just before the journal's completion record.
func (s *Setup) rejectCompletedFirstStart() error {
	const completed = "Appliance first-start already completed; refusing to recreate the KeePassXC database " +
		"or replay initial identity/storage mutations. Use normal administration or explicit recovery."
	state, stateErr := s.readStateStatus()
	var view *journalView
	var raw map[string]any
	var journalErr error
	if stateErr == nil && state == nil {
		view, raw, journalErr = s.loadJournal()
	}
	journalComplete := view != nil && view.Status == "complete"
	// A completed journal blocks re-entry whatever workflow it names: a
	// rewritten or truncated workflow must not turn the durable proof into
	// permission to recreate the KeePassXC database.
	identityOK := journalComplete && view.SchemaVersion == 1 && view.Workflow != ""
	switch firststartrule.Admit(stateErr != nil, state != nil, state != nil && state.Status == "complete",
		journalErr != nil, journalComplete, identityOK) {
	case firststartrule.Proceed:
		// The code after the switch admits the run.
	case firststartrule.StateUnreadable:
		return setupErrorf("Cannot verify first-start state safety at %s: %v", s.Cfg.StatePath, stateErr)
	case firststartrule.StateUnsupported:
		return setupErrorf("Cannot verify first-start state safety at %s: unsupported status", s.Cfg.StatePath)
	case firststartrule.JournalUnreadable:
		return setupErrorf("Cannot verify first-start journal safety at %s: %v", s.Cfg.JournalPath, journalErr)
	case firststartrule.JournalUnsupported:
		return setupErrorf("Cannot verify first-start journal safety at %s: unsupported journal identity", s.Cfg.JournalPath)
	case firststartrule.StateComplete, firststartrule.JournalComplete:
		return setupErrorf("%s", completed)
	}
	_, pending := raw["pendingCompletion"]
	final := view != nil && opjournal.Attach(s.Cfg.JournalPath, raw).StepComplete(firststartrule.StepFinal)
	switch firststartrule.Enter(view != nil, view.state(), view.firstStart(), final, pending, view.atFinal()) {
	case firststartrule.EntryForeign:
		return setupErrorf("Cannot verify first-start journal safety at %s: unsupported journal identity", s.Cfg.JournalPath)
	case firststartrule.EntryUnknown:
		return setupErrorf("Cannot verify first-start journal safety at %s: unsupported journal status", s.Cfg.JournalPath)
	case firststartrule.EntryCompleted:
		return setupErrorf("%s", completed)
	case firststartrule.EnterJournal:
		return nil
	case firststartrule.EnterEnrolled:
	}
	return s.requireFreshEnrollment()
}

// toAny converts a typed document to the generic form opjournal stores.
func toAny(value any) (any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return nascommon.JSONLoads(string(encoded))
}

// writeState publishes the final state. Administrators may read it; only root
// writes it, because boot decides from it whether setup is complete.
func (s *Setup) writeState(report setupReport) error {
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(bytes.TrimRight(encoded, "\n"), '\n')
	directory := filepath.Dir(s.Cfg.StatePath)
	if _, err := s.runRoot([]string{"install", "-d", "-m", "0750", "-o", "root", "-g", "wheel", directory}, RunOpts{}); err != nil {
		return err
	}
	temporary, err := os.CreateTemp("", "nas-setup-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	staged, err := os.CreateTemp(directory, ".first-start-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	if err := staged.Close(); err != nil {
		return err
	}
	if _, err := s.runRoot([]string{"install", "-m", "0640", "-o", "root", "-g", "wheel", temporary.Name(), staged.Name()}, RunOpts{}); err != nil {
		return err
	}
	file, err := os.Open(staged.Name())
	if err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(staged.Name(), s.Cfg.StatePath); err != nil {
		return err
	}
	return nascommon.FsyncDirectory(directory)
}

// readState decodes the persisted completion report strictly.
func (s *Setup) readState() (setupReport, error) {
	raw, err := os.ReadFile(s.Cfg.StatePath)
	if err != nil {
		return setupReport{}, err
	}
	var report setupReport
	return report, decodeStrict(raw, &report)
}

// setupStateMatches compares the persisted report with report on every
// field except the timestamps that change on each resume attempt.
func (s *Setup) setupStateMatches(report setupReport) bool {
	current, err := s.readState()
	if err != nil {
		return false
	}
	left, errLeft := json.Marshal(current.stable())
	right, errRight := json.Marshal(report.stable())
	return errLeft == nil && errRight == nil && bytes.Equal(left, right)
}
