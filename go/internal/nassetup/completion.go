package nassetup

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/firstrunrule"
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

func (s *Setup) completionFromJournal() (*setupReport, error) {
	view, raw, err := s.loadJournal()
	if err != nil || view == nil {
		return nil, err
	}
	journal := opjournal.Attach(s.Cfg.JournalPath, raw)
	pending, hasPending := raw["pendingCompletion"]
	final := journal.StepComplete("final-state")
	if view.Status != "complete" && !hasPending && !final {
		return nil, nil
	}
	if !view.firstRun() {
		return nil, setupErrorf("Setup completion evidence belongs to another operation; recover it explicitly")
	}
	var evidence any
	switch view.Status {
	case "complete":
		if !final {
			return nil, setupErrorf("Completed first-run journal lacks a final-state checkpoint; recover it explicitly")
		}
		evidence = raw["result"]
	case "pending", "running", "resuming", "reconciled", "failed":
		evidence = pending
		if final {
			evidence = journal.Result("final-state")
		}
	default:
		return nil, setupErrorf("First-run completion stopped at %q; acknowledge manual recovery before retrying", view.Status)
	}
	if view.Status == "failed" && (view.CurrentStep == nil || *view.CurrentStep != "final-state") {
		return nil, setupErrorf("First-run completion stopped before final-state; acknowledge manual recovery before retrying")
	}
	if value, ok := evidence.(map[string]any); ok {
		if redacted, _ := value["identityRuntimeToken"].(string); redacted == naslog.Redacted {
			// The journal redacts the report field by name. Its own step
			// records only whether installation succeeded, never the token.
			tokenStep, _ := journal.Result("identity-runtime-token").(map[string]any)
			if installed, ok := tokenStep["installed"].(bool); ok && journal.StepComplete("identity-runtime-token") {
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
		return nil, setupErrorf("Completed first-run journal does not contain a usable completion report; recover it explicitly")
	}
	metadata, _ := raw["metadata"].(map[string]any)
	digest, _ := metadata["planDigest"].(string)
	if digest != report.PlanDigest.String() {
		return nil, setupErrorf("Completed first-run journal contains conflicting plan evidence; recover it explicitly")
	}
	if final {
		step, _ := journal.Result("final-state").(map[string]any)
		if stepDigest, _ := step["planDigest"].(string); stepDigest != digest {
			return nil, setupErrorf("Completed first-run journal contains conflicting final-state evidence; recover it explicitly")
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
	if !view.firstRun() {
		return setupErrorf("Setup state is complete but %s belongs to another operation; reconcile it", s.Cfg.JournalPath)
	}
	metadata, _ := raw["metadata"].(map[string]any)
	if digest, present := metadata["planDigest"]; present {
		if value, ok := digest.(string); !ok || value != report.PlanDigest.String() {
			return setupErrorf("First-run journal does not match the completed setup report; inspect the journal and recover explicitly")
		}
	}
	if view.Status == "complete" {
		value, _ := raw["result"].(map[string]any)
		if digest, present := value["planDigest"]; present {
			if text, ok := digest.(string); !ok || text != report.PlanDigest.String() {
				return setupErrorf("Completed first-run journal does not match the setup report; recover it explicitly")
			}
		}
		return nil
	}
	if !firstrunrule.FinishInterrupted(view.Status) &&
		view.Status != "reconciled" &&
		!(view.Status == "failed" && view.CurrentStep != nil && *view.CurrentStep == firstrunrule.StepFinal) {
		return setupErrorf("Setup state is complete but %s stopped at %q; acknowledge manual recovery before retrying", s.Cfg.JournalPath, view.Status)
	}
	journal := opjournal.Attach(s.Cfg.JournalPath, raw)
	pending, _ := raw["pendingCompletion"].(map[string]any)
	pendingDigest, _ := pending["planDigest"].(string)
	if view.Status == "reconciled" || view.Status == "failed" {
		if _, validDigest := metadata["planDigest"].(string); !validDigest ||
			(!journal.StepComplete("final-state") && pendingDigest != report.PlanDigest.String() &&
				(view.CurrentStep == nil || *view.CurrentStep != "final-state")) {
			return setupErrorf("Acknowledged journal does not match the completed setup report; inspect the journal and recover explicitly")
		}
	}
	value, err := toAny(report)
	if err != nil {
		return err
	}
	// The published completion report is the authority for the window between
	// the state write and the final-state record.
	return journal.Settle(firstrunrule.StepFinal, value)
}

// rejectCompletedFirstRun refuses to initialize an appliance again. Both
// durable authorities are checked: the final state can be missing after a
// crash while the journal is already complete, or the state can be published
// just before the journal's completion record.
func (s *Setup) rejectCompletedFirstRun() error {
	const completed = "Appliance first-run already completed; refusing to recreate the KeePassXC database " +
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
	switch firstrunrule.Admit(stateErr != nil, state != nil, state != nil && state.Status == "complete",
		journalErr != nil, journalComplete, identityOK) {
	case firstrunrule.Proceed:
		// The code after the switch admits the run.
	case firstrunrule.StateUnreadable:
		return setupErrorf("Cannot verify first-run state safety at %s: %v", s.Cfg.StatePath, stateErr)
	case firstrunrule.StateUnsupported:
		return setupErrorf("Cannot verify first-run state safety at %s: unsupported status", s.Cfg.StatePath)
	case firstrunrule.JournalUnreadable:
		return setupErrorf("Cannot verify first-run journal safety at %s: %v", s.Cfg.JournalPath, journalErr)
	case firstrunrule.JournalUnsupported:
		return setupErrorf("Cannot verify first-run journal safety at %s: unsupported journal identity", s.Cfg.JournalPath)
	case firstrunrule.StateComplete, firstrunrule.JournalComplete:
		return setupErrorf("%s", completed)
	}
	if view != nil {
		if view.SchemaVersion != 1 || view.Workflow != Workflow {
			return setupErrorf("Cannot verify first-run journal safety at %s: unsupported journal identity", s.Cfg.JournalPath)
		}
		switch view.Status {
		case "pending", "running", "resuming", "failed", "manual-recovery-required", "reconciled", "cancelled", "complete":
		default:
			return setupErrorf("Cannot verify first-run journal safety at %s: unsupported journal status", s.Cfg.JournalPath)
		}
		journal := opjournal.Attach(s.Cfg.JournalPath, raw)
		_, pendingCompletion := raw["pendingCompletion"]
		if pendingCompletion || journal.StepComplete(firstrunrule.StepFinal) ||
			(view.CurrentStep != nil && *view.CurrentStep == firstrunrule.StepFinal) {
			return setupErrorf("%s", completed)
		}
		return nil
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
	staged, err := os.CreateTemp(directory, ".first-run-state-*")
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
