package nassetup

import (
	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// abandonFirstStart ends an unfinished first start so that a new one may use other
// disks, encryption, names or passwords. It destroys nothing: it refuses while
// a pool that the run created exists and once accounts have been created. A
// pool that existed before stays as it is, and the new run adopts it again.
func (s *Setup) abandonFirstStart() (*firstStartStatus, error) {
	if s.Euid() != 0 {
		return nil, setupErrorf("Abandoning the first start requires root")
	}
	state, err := s.readStateStatus()
	if err != nil {
		return nil, err
	}
	view, raw, err := s.loadJournal()
	if err != nil {
		return nil, err
	}
	if state != nil || !view.firstStart() || view.Status == "complete" || view.Status == "cancelled" {
		return nil, setupErrorf("There is no unfinished first start to abandon")
	}
	journal := opjournal.Attach(s.Cfg.JournalPath, raw)
	steps, _ := raw["steps"].(map[string]any)
	for step := range steps {
		if !firststartrule.Abandonable(step) {
			return nil, setupErrorf("The first start already reached %q and changed accounts; finish it, or reinstall the system to start over", step)
		}
	}
	if view.storageStarted() && view.StorageMutation != storageplanrule.MutationReuse {
		if err := s.requireNoManagedPool(); err != nil {
			return nil, err
		}
	}
	if err := journal.Cancel(); err != nil {
		return nil, err
	}
	status, err := s.prepareFirstStart(view.ConfigPath)
	return &status, err
}

// requireNoManagedPool proves that the run left no pool, also none that is only
// not imported.
func (s *Setup) requireNoManagedPool() error {
	if err := s.requireIdleStorageHost(); err != nil {
		return err
	}
	present, err := s.poolExists(defaultProbe)
	if err != nil {
		return err
	}
	if !present {
		if present, err = s.poolImportable(); err != nil {
			return err
		}
	}
	if present {
		return setupErrorf("The first start created the ZFS pool %s. Finish the first start, or destroy the pool yourself if it holds nothing you need, then repeat this command", s.Cfg.StoragePool)
	}
	return nil
}
