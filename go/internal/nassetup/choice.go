package nassetup

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// algorithms are the ciphers of an encrypted dataset, the recommended one first.
var algorithms = []string{"aes-256-gcm", "aes-192-gcm", "aes-128-gcm"}

// storageChoice is what the operator selects about the pool besides its disks.
// An empty value keeps the current one.
type storageChoice struct {
	Backend   storageplanrule.Backend `json:"backend,omitempty"`
	Pool      string                  `json:"pool,omitempty"`
	Dataset   string                  `json:"dataset,omitempty"`
	Algorithm string                  `json:"algorithm,omitempty"`
}

// chooseStorage makes this run use the choice. saveStorageChoice makes it last.
func (s *Setup) chooseStorage(choice storageChoice) error {
	if choice.Backend != "" {
		if _, known := storageplanrule.CapabilitiesOf(choice.Backend); !known {
			return setupErrorf("The NAS does not know the file system %q", choice.Backend)
		}
		s.Cfg.StorageBackend = choice.Backend
	}
	if choice.Algorithm != "" {
		if !slices.Contains(algorithms, choice.Algorithm) {
			return setupErrorf("The NAS does not offer the cipher %q", choice.Algorithm)
		}
		s.Cfg.Algorithm = choice.Algorithm
	}
	if choice.Pool == "" {
		choice.Pool = s.Cfg.ZFSPool.String()
	} else if choice.Dataset == "" && choice.Pool != s.Cfg.ZFSPool.String() {
		choice.Dataset = choice.Pool + "/nas"
	}
	if choice.Dataset == "" {
		choice.Dataset = s.Cfg.ZFSDataset.String()
	}
	pool, err := NewPoolName(choice.Pool)
	if err != nil {
		return setupErrorf("%q cannot be the name of a pool: use letters, digits and _ . : - after a letter, and none of the words of ZFS", choice.Pool)
	}
	dataset, err := NewDatasetName(choice.Dataset, pool)
	if err != nil {
		return setupErrorf("%q cannot be the dataset of the NAS: it is a name below the pool, such as %s/nas", choice.Dataset, choice.Pool)
	}
	s.Cfg.ZFSPool, s.Cfg.ZFSDataset = pool, dataset
	return nil
}

// saveStorageChoice writes the choice for the commands and units of the NAS.
// Shells and systemd read the file, so it only gets values that passed the rules
// above: none of them holds a space, a quote or a dollar sign.
func (s *Setup) saveStorageChoice() error {
	directory := filepath.Dir(s.Cfg.StorageChoicePath)
	// #nosec G301 -- every command of the NAS reads the choice, which is no secret.
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	return statefile.Write(s.Cfg.StorageChoicePath, fmt.Appendf(nil,
		"NAS_STORAGE_BACKEND=%s\nNAS_ZFS_POOL=%s\nNAS_ZFS_DATASET=%s\nNAS_ZFS_ALGORITHM=%s\n",
		s.Cfg.StorageBackend, s.Cfg.ZFSPool, s.Cfg.ZFSDataset, s.Cfg.Algorithm), 0o644)
}
