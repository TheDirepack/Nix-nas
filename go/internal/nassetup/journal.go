package nassetup

import (
	"encoding/json"
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournalrule"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// RecoveryGuidance is appended to every manual-recovery message.
const RecoveryGuidance = "Inspect `sudo nas-setup status` from the console or SSH and repair the failed step. Then acknowledge the " +
	"recovery on Cockpit's First start page or with `sudo nas-setup reconcile-first-start --note ...`, and reload " +
	"setup. Retrying uses the same administrator and KeePassXC passwords. To start over while no storage " +
	"exists yet, run `sudo nas-setup abandon-first-start` instead."

type journalUnreadableError struct{ msg string }

func (e *journalUnreadableError) Error() string { return e.msg }

// journalView is the typed projection of the journal document that the
// opjournal package stores as a generic object. The projection happens once;
// a field of an unexpected type reads as its zero value, which no check
// accepts as a valid first-start journal.
type journalView struct {
	SchemaVersion   int
	Workflow        string
	Status          string
	Fingerprint     string
	CurrentStep     *string
	UpdatedAt       *int64
	Error           string
	StorageMutation string
	HasStorageStep  bool
	ConfigPath      string
	// EncryptStorage is the encryption choice the run started with.
	EncryptStorage *bool
	Verifier       *secret.Verifier
	// Started means a step ran, so the passwords may already be in use.
	Started bool
}

func viewJournal(raw map[string]any) *journalView {
	if raw == nil {
		return nil
	}
	view := &journalView{}
	if n, ok := integerOf(raw["schemaVersion"]); ok {
		view.SchemaVersion = int(n)
	}
	view.Workflow, _ = raw["workflow"].(string)
	view.Status, _ = raw["status"].(string)
	view.Fingerprint, _ = raw["fingerprint"].(string)
	view.Error, _ = raw["error"].(string)
	if step, ok := raw["currentStep"].(string); ok {
		view.CurrentStep = &step
	}
	if n, ok := integerOf(raw["updatedAt"]); ok {
		view.UpdatedAt = &n
	}
	if metadata, ok := raw["metadata"].(map[string]any); ok {
		view.StorageMutation, _ = metadata["storageMutation"].(string)
		view.ConfigPath, _ = metadata["configPath"].(string)
		if encrypt, ok := metadata["encryptStorage"].(bool); ok {
			view.EncryptStorage = &encrypt
		}
		if _, present := metadata["storageMutation"]; present && view.StorageMutation == "" {
			view.StorageMutation = "?"
		}
	}
	if steps, ok := raw["steps"].(map[string]any); ok {
		view.Started = len(steps) > 0
		_, view.HasStorageStep = steps[firststartrule.StepStorage].(map[string]any)
	}
	if verifier, ok := raw["passwordVerifier"].(map[string]any); ok {
		v := secret.Verifier{}
		v.Algorithm, _ = verifier["algorithm"].(string)
		v.Salt, _ = verifier["salt"].(string)
		v.Digest, _ = verifier["digest"].(string)
		view.Verifier = &v
	}
	return view
}

func integerOf(value any) (int64, bool) {
	switch t := value.(type) {
	case int:
		return int64(t), true
	case int64:
		return t, true
	case json.Number:
		n, err := t.Int64()
		return n, err == nil
	}
	return 0, false
}

func (v *journalView) firstStart() bool {
	return v != nil && v.SchemaVersion == 1 && v.Workflow == Workflow
}

// state is the status of the journal; a missing one has none.
func (v *journalView) state() opjournalrule.State {
	if v == nil {
		return opjournalrule.Unknown
	}
	return opjournalrule.Parse(v.Status)
}

// atFinal reports that the final step is the current one.
func (v *journalView) atFinal() bool {
	return v != nil && v.CurrentStep != nil && *v.CurrentStep == firststartrule.StepFinal
}

// storageStarted reports that this run already mutated the storage, so the
// configured disks hold its pool and must never be offered for erasure again.
func (v *journalView) storageStarted() bool {
	return v.firstStart() && v.Status != "cancelled" && storageplanrule.Started(v.StorageMutation, v.HasStorageStep)
}

// journalSummary is the non-secret state of an unfinished first start.
type journalSummary struct {
	SchemaVersion   int     `json:"schemaVersion"`
	Workflow        string  `json:"workflow"`
	Status          string  `json:"status"`
	Step            *string `json:"step"`
	UpdatedAt       *int64  `json:"updatedAt"`
	Error           string  `json:"error,omitempty"`
	StorageMutation string  `json:"storageMutation,omitempty"`
	EncryptStorage  *bool   `json:"encryptStorage,omitempty"`
}

func summarize(view *journalView) *journalSummary {
	if view == nil || view.Status == "complete" || view.Status == "cancelled" {
		return nil
	}
	summary := &journalSummary{
		SchemaVersion: view.SchemaVersion, Workflow: view.Workflow, Status: view.Status,
		Step: view.CurrentStep, UpdatedAt: view.UpdatedAt, Error: view.Error, EncryptStorage: view.EncryptStorage,
	}
	if view.CurrentStep != nil && *view.CurrentStep == firststartrule.StepStorage && view.StorageMutation != "" {
		summary.StorageMutation = view.StorageMutation
	}
	return summary
}

func (j *journalSummary) firstStart() bool {
	return j != nil && j.SchemaVersion == 1 && j.Workflow == Workflow
}

// position is the verified-rule view of j; a nil summary is no first start.
func (j *journalSummary) position() setuprule.JournalPosition {
	if j == nil {
		return setuprule.JournalPosition{}
	}
	position := setuprule.JournalPosition{FirstStart: j.firstStart(), Status: j.Status}
	if j.Step != nil {
		position.Step = *j.Step
	}
	return position
}

func storageInterrupted(j *journalSummary) bool { return j.position().StorageInterrupted() }

// setupJournalBlocker explains why a worker would refuse this journal, or
// returns "" when submission can resume it.
func setupJournalBlocker(summary *journalSummary) string {
	if summary == nil {
		return ""
	}
	if !summary.firstStart() {
		return "The first-start journal belongs to another operation or an unsupported version."
	}
	if opjournalrule.Parse(summary.Status) == opjournalrule.Unknown {
		return "The first-start journal has an unrecognized status " + strconv.Quote(summary.Status) + "."
	}
	if !summary.position().Blocked() {
		return ""
	}
	step := "final verification"
	if summary.Step != nil && *summary.Step != "" {
		step = *summary.Step
	}
	return "Setup stopped at " + step + " and needs manual recovery."
}

// loadJournal reads the first-start journal as a typed view plus the raw
// document the opjournal package mutates.
func (s *Setup) loadJournal() (*journalView, map[string]any, error) {
	raw, err := opjournal.LoadJSON(s.Cfg.JournalPath)
	return viewJournal(raw), raw, err
}

// loadSetupJournal reads the root-only journal, escalating only for a
// non-root local administrator.
func (s *Setup) loadSetupJournal() (*journalView, error) {
	if _, err := s.ReadFile(s.Cfg.JournalPath); err == nil || s.Euid() == 0 || !errors.Is(err, fs.ErrPermission) {
		view, _, err := s.loadJournal()
		return view, err
	}
	completed, err := s.runRootNoninteractive([]string{"cat", "--", s.Cfg.JournalPath}, RunOpts{NoCheck: true, Timeout: StatusStorageProbeSeconds * time.Second})
	if err != nil {
		return nil, &journalUnreadableError{err.Error()}
	}
	if completed.ReturnCode != 0 {
		detail := strings.TrimSpace(completed.Stderr)
		if detail == "" {
			detail = "privileged read of the first-start journal is unavailable"
		}
		return nil, &journalUnreadableError{detail}
	}
	if strings.TrimSpace(completed.Stdout) == "" {
		return nil, nil
	}
	var raw map[string]any
	decoded, err := nascommon.JSONLoads(completed.Stdout)
	if err == nil {
		var ok bool
		raw, ok = decoded.(map[string]any)
		if !ok {
			err = errors.New("not an object")
		}
	}
	if err != nil {
		return nil, &opjournal.JournalError{Msg: "Invalid operation journal: " + s.Cfg.JournalPath}
	}
	return viewJournal(raw), nil
}

// requireIdleStorageHost refuses while a storage mutation may still be running.
func (s *Setup) requireIdleStorageHost() error {
	units, err := s.runRoot([]string{"systemctl", "list-units", "--plain", "--no-legend", "--no-pager", "nas-storage-host-*.service"}, RunOpts{})
	if err != nil {
		return err
	}
	if strings.TrimSpace(units.Stdout) != "" {
		return setupErrorf("Wait for the first-start storage units to stop first")
	}
	return nil
}
