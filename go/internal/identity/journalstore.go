package identity

import (
	"encoding/json"
	"errors"
	"sort"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
)

// The shared opjournal package stores free-form maps. This file is the only
// place those maps meet the typed account workflow: results are converted on
// the way in and decoded into journalView on the way out.

const accountWorkflow = "authentik-account-plan"

type stepView struct {
	Status string `json:"status"`
}

// journalView is the typed view of an account journal record.
type journalView struct {
	SchemaVersion int                 `json:"schemaVersion"`
	Workflow      string              `json:"workflow"`
	Fingerprint   string              `json:"fingerprint"`
	Status        string              `json:"status"`
	Steps         map[string]stepView `json:"steps"`
}

func viewJournal(record map[string]any) (journalView, error) {
	encoded, err := json.Marshal(record)
	if err != nil {
		return journalView{}, syncErrFrom(err, "Account journal is malformed")
	}
	var view journalView
	if err := decodeLenient(encoded, &view); err != nil {
		return journalView{}, syncErr("Account journal has malformed steps")
	}
	return view, nil
}

func journalAsSyncError(err error) error {
	var journalErr *opjournal.JournalError
	if errors.As(err, &journalErr) {
		return syncErr("%s", journalErr.Msg)
	}
	return err
}

func asMap(value any) map[string]any {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(encoded, &out) != nil {
		return nil
	}
	return out
}

func stepStatuses(steps map[string]stepView) map[string]string {
	out := map[string]string{}
	for name, step := range steps {
		out[name] = step.Status
	}
	return out
}

// AccountJournalState is the recovery metadata of the account journal; it
// never carries plan results or passwords.
type AccountJournalState struct {
	Exists      bool              `json:"exists"`
	Path        string            `json:"path"`
	Status      string            `json:"status,omitempty"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	Revision    string            `json:"revision,omitempty"`
	Steps       map[string]string `json:"steps,omitempty"`
}

// journalRevision identifies the exact journal state an operator inspected.
func journalRevision(record map[string]any) (string, error) {
	encoded, err := json.Marshal(record)
	if err != nil {
		return "", err
	}
	return sha256Hex(encoded), nil
}

// AccountJournalStatus reports the account journal's recovery metadata.
func AccountJournalStatus(cfg Config) (AccountJournalState, error) {
	record, err := opjournal.LoadJSON(cfg.AccountJournalPath.String())
	if err != nil {
		return AccountJournalState{}, journalAsSyncError(err)
	}
	if record == nil {
		return AccountJournalState{Path: cfg.AccountJournalPath.String()}, nil
	}
	view, err := viewJournal(record)
	if err != nil {
		return AccountJournalState{}, err
	}
	revision, err := journalRevision(record)
	if err != nil {
		return AccountJournalState{}, err
	}
	return AccountJournalState{Exists: true, Path: cfg.AccountJournalPath.String(), Status: view.Status,
		Fingerprint: view.Fingerprint, Revision: revision, Steps: stepStatuses(view.Steps)}, nil
}

func sortedNames(names []string) []string {
	out := append([]string{}, names...)
	sort.Strings(out)
	return out
}
