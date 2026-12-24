package nasstate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/restorerule"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

type rollbackFile struct {
	path     string
	size     int64
	modified time.Time
}

func (m *Manager) rollbackFiles() ([]rollbackFile, error) {
	matches, err := filepath.Glob(filepath.Join(m.cfg.RollbackRoot, "rollback-*.tar.gz"))
	if err != nil {
		return nil, err
	}
	files := make([]rollbackFile, 0, len(matches))
	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil {
			return nil, err
		}
		files = append(files, rollbackFile{match, info.Size(), info.ModTime()})
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].modified.After(files[j].modified) })
	return files, nil
}

func resolved(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	if absolute, err := filepath.Abs(path); err == nil {
		return absolute
	}
	return path
}

func (m *Manager) pruneRollbacks(keep string) error {
	journal, err := m.loadRestoreJournal()
	if err != nil {
		return err
	}
	pinned := ""
	if keep != "" {
		pinned = resolved(keep)
	}
	if journal.unresolved() && journal.RollbackBundle != nil && *journal.RollbackBundle != "" {
		pinned = resolved(*journal.RollbackBundle)
	}
	files, err := m.rollbackFiles()
	if err != nil {
		return err
	}
	now := m.now()
	for index, item := range files {
		tooOld := setuprule.Expired(max(0, now.UnixNano()), max(0, item.modified.UnixNano()), m.cfg.RollbackRetainSeconds)
		if restorerule.Prune(int64(index), m.cfg.RollbackRetainCount, pinned != "" && resolved(item.path) == pinned, tooOld) {
			if err := os.Remove(item.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// RollbackInfo describes one retained rollback bundle.
type RollbackInfo struct {
	Path       string `json:"path"`
	Bytes      int64  `json:"bytes"`
	ModifiedAt int64  `json:"modifiedAt"`
}

// RollbackInventory lists the retained rollback bundles and the policy.
type RollbackInventory struct {
	Root             string         `json:"root"`
	RetentionCount   int64          `json:"retentionCount"`
	RetentionSeconds int64          `json:"retentionSeconds"`
	Bundles          []RollbackInfo `json:"bundles"`
}

func (m *Manager) rollbackInventory() (RollbackInventory, error) {
	if err := m.secureRollbackRoot(); err != nil {
		return RollbackInventory{}, err
	}
	files, err := m.rollbackFiles()
	if err != nil {
		return RollbackInventory{}, err
	}
	bundles := make([]RollbackInfo, 0, len(files))
	for _, item := range files {
		bundles = append(bundles, RollbackInfo{item.path, item.size, item.modified.Unix()})
	}
	return RollbackInventory{m.cfg.RollbackRoot, m.cfg.RollbackRetainCount, m.cfg.RollbackRetainSeconds, bundles}, nil
}
