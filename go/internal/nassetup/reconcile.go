package nassetup

import (
	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

type reconcileResult struct {
	OK               bool    `json:"ok"`
	Journal          string  `json:"journal"`
	Status           string  `json:"status"`
	FirstStartStatus *string `json:"firstStartStatus"`
	Message          string  `json:"message"`
}

func (s *Setup) reconcileFirstStart(note string) (reconcileResult, error) {
	view, raw, err := s.loadJournal()
	if err != nil {
		return reconcileResult{}, err
	}
	if summary := summarize(view); summary != nil && storageInterrupted(summary) {
		if err := s.requireIdleStorageHost(); err != nil {
			return reconcileResult{}, err
		}
		if storageplanrule.ReconcilePoolRequired(summary.StorageMutation) {
			exists, err := s.poolExists(defaultProbe)
			if err != nil {
				return reconcileResult{}, err
			}
			if !exists {
				return reconcileResult{}, setupErrorf("Recover or import the original ZFS pool %s before acknowledging storage recovery", s.Cfg.StoragePool)
			}
		}
		if summary.Status == "running" {
			metadata, ok := raw["metadata"].(map[string]any)
			if !ok {
				metadata = map[string]any{}
				raw["metadata"] = metadata
			}
			if _, set := metadata["storageMutation"]; !set {
				metadata["storageMutation"] = storageplanrule.MutationCreate
			}
			journal := opjournal.Attach(s.Cfg.JournalPath, raw)
			if err := journal.FailStep(firststartrule.StepStorage, "Storage mutation was interrupted", true); err != nil {
				return reconcileResult{}, err
			}
		}
	}
	journal, err := opjournal.AcknowledgeManualRecovery(s.Cfg.JournalPath, Workflow, note)
	if err != nil {
		return reconcileResult{}, err
	}
	var republished *string
	if configPath := viewJournal(journal.Document()).ConfigPath; configPath != "" {
		if status, err := s.prepareFirstStart(configPath); err != nil {
			s.progress("acknowledged recovery but could not republish first-start status: %v", err)
		} else {
			republished = &status.Status
		}
	}
	return reconcileResult{OK: true, Journal: s.Cfg.JournalPath, Status: viewJournal(journal.Document()).Status, FirstStartStatus: republished,
		Message: "Manual recovery was acknowledged. Run first-start again with the original inputs to resume."}, nil
}
