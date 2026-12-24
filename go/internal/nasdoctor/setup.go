package nasdoctor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// setupFile holds the only fields of the setup files the doctor interprets;
// other fields belong to the components that write them.
type setupFile struct {
	Status     string  `json:"status"`
	PlanDigest *string `json:"planDigest"`
	Error      *string `json:"error"`
}

// readSetupFile decodes an optional JSON object; a missing file is nil.
func readSetupFile(path string) (*setupFile, error) {
	// #nosec G304 -- reads the configured appliance setup status file.
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var value setupFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&value); err != nil || decoder.More() {
		return nil, fmt.Errorf("%s: not a JSON object with typed status fields", path)
	}
	return &value, nil
}

func (d *Doctor) setupChecks() []Check {
	unreadable := func(err error) []Check {
		return []Check{check("setup.state", Critical, "Setup state is unreadable").detail(err.Error()).
			remediation("Inspect and restore the setup journal/state from a trusted backup")}
	}
	state, err := readSetupFile(d.cfg.SetupState)
	if err != nil {
		return unreadable(err)
	}
	journal, err := readSetupFile(d.cfg.SetupJournal)
	if err != nil {
		return unreadable(err)
	}
	first, err := readSetupFile(d.cfg.FirstStart)
	if err != nil {
		return unreadable(err)
	}
	var checks []Check
	journalStatus := ""
	if journal != nil {
		journalStatus = journal.Status
		failure := "unknown failure"
		if journal.Error != nil && *journal.Error != "" {
			failure = *journal.Error
		}
		switch journalStatus {
		case "manual-recovery-required":
			detail := "journal stopped at a non-compensatable boundary"
			if journal.Error != nil && *journal.Error != "" {
				detail = *journal.Error
			}
			checks = append(checks, check("setup.journal", Critical, "First-start requires manual recovery").detail(detail).
				remediation("Use sudo nas-setup status and sudo nas-setup reconcile-first-start before retrying"))
		case "failed":
			checks = append(checks, check("setup.journal", Warning, "First-start journal records a failed attempt").detail(failure))
		case "pending", "running", "resuming", "cancelled":
			checks = append(checks, check("setup.journal", Info, "First-start journal is "+journalStatus))
		case "reconciled":
			checks = append(checks, check("setup.journal", Info, "The recovery of the first start was acknowledged; the setup can run again"))
		case "complete":
			checks = append(checks, check("setup.journal", OK, "First-start journal is committed"))
		default:
			checks = append(checks, check("setup.journal", Warning, "First-start journal has an unknown status").detail(journalStatus))
		}
	}
	stateStatus := ""
	switch {
	case state != nil:
		stateStatus = state.Status
		switch {
		case stateStatus == "complete":
			switch {
			case state.PlanDigest == nil || !setuprule.ValidDigest(*state.PlanDigest):
				checks = append(checks, check("setup.state", Critical, "Completed setup state has no valid plan digest"))
			default:
				checks = append(checks, check("setup.state", OK, "Setup state is complete and bound to a plan digest"))
			}
		default:
			checks = append(checks, check("setup.state", Critical, "Setup state has an invalid completion status").detail(stateStatus))
		}
	default:
		status := ""
		if first != nil {
			status = first.Status
		}
		switch status {
		case "ready", "configuration-missing", "configuration-invalid":
			checks = append(checks, check("setup.state", Info, fmt.Sprintf("Initial setup is not complete (%s)", status)))
		case "manual-recovery-required", "journal-invalid", "journal-unreadable", "state-invalid":
			checks = append(checks, check("setup.state", Warning, fmt.Sprintf("Initial setup needs attention (%s)", status)).
				remediation("Run sudo nas-setup status"))
		default:
			checks = append(checks, check("setup.state", Warning, "Setup state is absent and first-start readiness is unknown"))
		}
	}
	if stateStatus == "complete" && journalStatus != "complete" {
		checks = append(checks, check("setup.commit-consistency", Critical, "Durable setup state and journal commit disagree").
			detail(fmt.Sprintf("state=%s, journal=%s", stateStatus, journalStatus)))
	}
	return checks
}
