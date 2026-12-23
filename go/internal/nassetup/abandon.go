package nassetup

import (
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/firstrunrule"
	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
)

// abandonFirstRun ends an unfinished first run so that a new one may use other
// disks, encryption, names or passwords. It destroys nothing: it refuses while
// the storage of the run exists and once accounts have been created.
func (s *Setup) abandonFirstRun() (*firstStartStatus, error) {
	if s.Euid() != 0 {
		return nil, setupErrorf("Abandoning the first run requires root")
	}
	state, err := s.readStateStatus()
	if err != nil {
		return nil, err
	}
	view, raw, err := s.loadJournal()
	if err != nil {
		return nil, err
	}
	if state != nil || !view.firstRun() || view.Status == "complete" || view.Status == "cancelled" {
		return nil, setupErrorf("There is no unfinished first run to abandon")
	}
	journal := &opjournal.OperationJournal{Path: s.Cfg.JournalPath, Value: raw}
	steps, _ := raw["steps"].(map[string]any)
	for step := range steps {
		if !firstrunrule.Abandonable(step) {
			return nil, setupErrorf("The first run already reached %q and changed accounts; finish it, or reinstall the system to start over", step)
		}
	}
	if view.storageStarted() {
		if err := s.requireNoManagedStorage(view.StorageMutation == firststartrule.MutationReuse); err != nil {
			return nil, err
		}
	}
	if err := journal.Cancel(); err != nil {
		return nil, err
	}
	status, err := s.prepareFirstStart(view.ConfigPath)
	return &status, err
}

// requireNoManagedStorage proves that the run left no storage: no pool, also
// none that is only not imported, or no dataset in a pool that existed before.
func (s *Setup) requireNoManagedStorage(reused bool) error {
	if err := s.requireIdleStorageHost(); err != nil {
		return err
	}
	pool := s.Cfg.ZFSPool.String()
	present, err := s.poolExists(defaultProbe)
	if err != nil {
		return err
	}
	if present && reused {
		if present, err = s.datasetExists(defaultProbe); err != nil {
			return err
		}
	} else if !present {
		// zpool import without a name only lists, and exits 1 when nothing is
		// available.
		listed, err := s.runStorageHost([]string{"zpool", "import"}, RunOpts{NoCheck: true, Timeout: s.Cfg.CommandTimeout}, "")
		if err != nil {
			return err
		}
		if listed.ReturnCode > 1 {
			return setupErrorf("Unable to list importable ZFS pools: %s", strings.TrimSpace(listed.Stderr))
		}
		present = slices.ContainsFunc(strings.Split(listed.Stdout, "\n"), func(line string) bool {
			fields := strings.Fields(line)
			return len(fields) >= 2 && fields[0] == "pool:" && fields[1] == pool
		})
	}
	if present {
		return setupErrorf("The ZFS dataset %s or its pool exists. Finish the first run, or destroy it yourself if it holds nothing you need, then repeat this command", s.Cfg.ZFSDataset)
	}
	return nil
}
