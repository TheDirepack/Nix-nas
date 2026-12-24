package appsource

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// ManagedPath admits an application source of one kind: a directory with
// fs.ModeDir, a regular file with 0.
func ManagedPath(root, serviceID, value string, kind fs.FileMode) (string, error) {
	unavailable := fmt.Errorf("managed source for service %q must exist beneath its managed app root", serviceID)
	safe, err := syspath.NewAbs(value)
	if err != nil || !rootedfs.Beneath(root, safe.String()) {
		return "", unavailable
	}
	resolvedRoot, rootErr := filepath.EvalSymlinks(root)
	resolved, err := filepath.EvalSymlinks(safe.String())
	if rootErr != nil || err != nil || !rootedfs.Beneath(resolvedRoot, resolved) {
		return "", unavailable
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", unavailable
	}
	if info.Mode().Type() != kind {
		name := "file"
		if kind == fs.ModeDir {
			name = "directory"
		}
		return "", fmt.Errorf("managed source for service %q must name a %s", serviceID, name)
	}
	return safe.String(), nil
}
