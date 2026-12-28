package nassetup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// algorithms are the ciphers of an encrypted ZFS dataset, the recommended one first.
var (
	algorithms      = []string{"aes-256-gcm", "aes-192-gcm", "aes-128-gcm"}
	btrfsAlgorithms = []string{"aes-xts-plain64"}
)

func algorithmsFor(backend storageplanrule.Backend) []string {
	if backend == storageplanrule.Btrfs {
		return btrfsAlgorithms
	}
	return algorithms
}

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
		if choice.Algorithm == "" && !slices.Contains(algorithmsFor(s.Cfg.StorageBackend), s.Cfg.Algorithm) {
			s.Cfg.Algorithm = algorithmsFor(s.Cfg.StorageBackend)[0]
		}
	}
	if choice.Algorithm != "" {
		if !slices.Contains(algorithmsFor(s.Cfg.StorageBackend), choice.Algorithm) {
			return setupErrorf("The NAS does not offer the cipher %q", choice.Algorithm)
		}
		s.Cfg.Algorithm = choice.Algorithm
	}
	if choice.Pool == "" {
		choice.Pool = s.Cfg.StoragePool.String()
	} else if choice.Dataset == "" && choice.Pool != s.Cfg.StoragePool.String() {
		choice.Dataset = choice.Pool + "/nas"
	}
	if choice.Dataset == "" {
		choice.Dataset = s.Cfg.StorageVolume.String()
	}
	pool, err := NewPoolName(choice.Pool)
	if err != nil {
		return setupErrorf("%q cannot be the name of a pool: use letters, digits and _ . : - after a letter, and none of the words of ZFS", choice.Pool)
	}
	dataset, err := NewDatasetName(choice.Dataset, pool)
	if err != nil {
		return setupErrorf("%q cannot be the dataset of the NAS: it is a name below the pool, such as %s/nas", choice.Dataset, choice.Pool)
	}
	s.Cfg.StoragePool, s.Cfg.StorageVolume = pool, dataset
	return nil
}

// saveStorageChoice writes the choice for the commands and units of the NAS.
// Shells and systemd read the file, so it only gets values that passed the rules
// above: none of them holds a space, a quote or a dollar sign.
func (s *Setup) saveStorageChoice() error {
	return writeStorageFile(s.Cfg.StorageChoicePath, fmt.Appendf(nil,
		"NAS_STORAGE_BACKEND=%s\nNAS_STORAGE_POOL=%s\nNAS_STORAGE_VOLUME=%s\nNAS_STORAGE_CIPHER=%s\n",
		s.Cfg.StorageBackend, s.Cfg.StoragePool, s.Cfg.StorageVolume, s.Cfg.Algorithm))
}

// recordStorage keeps how the pool is built, for a recovery. host is for a caller
// that does not see the disks itself.
func (s *Setup) recordStorage(host bool) error {
	raw, err := os.ReadFile(s.Cfg.StorageRecordPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var earlier storage.Record
	if json.Unmarshal(raw, &earlier) != nil {
		earlier = storage.Record{} // a damaged record is replaced
	}
	record, err := storage.Describe(s.storage(host, defaultProbe), s.Cfg.StoragePool.String(), s.Cfg.StorageVolume.String(), s.Cfg.SysBlockRoot, earlier)
	if err != nil {
		return err
	}
	// The entry of the KeePassXC database holds one line.
	current, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if current = append(current, '\n'); bytes.Equal(raw, current) {
		return nil
	}
	return writeStorageFile(s.Cfg.StorageRecordPath, current)
}

// writeStorageFile writes one of the files that every command of the NAS reads.
// They hold no secret.
func writeStorageFile(path string, raw []byte) error {
	// #nosec G301 -- see above
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return statefile.Write(path, raw, 0o644)
}
