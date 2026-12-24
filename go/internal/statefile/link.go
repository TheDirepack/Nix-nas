package statefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
)

func EnsureRealDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("generation path is not a real directory: %s", path)
	}
	return nil
}

// ReplaceLink returns an outcome.Error when the link names the target
// and only the sync of its directory failed.
func ReplaceLink(path, target string, syncDirectory func(string) error) error {
	parent := filepath.Dir(path)
	staging, err := os.MkdirTemp(parent, ".nas-v2-link-")
	if err != nil {
		return err
	}
	defer os.Remove(staging)
	candidate := filepath.Join(staging, "link")
	if err := os.Symlink(target, candidate); err != nil {
		return err
	}
	defer os.Remove(candidate)
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info != nil && info.Mode()&os.ModeSymlink == 0 && !info.Mode().IsRegular() {
		return fmt.Errorf("invalid generation link destination %s", path)
	}
	if err := os.Rename(candidate, path); err != nil {
		return err
	}
	return outcome.Committed("generation link "+path, syncDirectory(parent))
}
