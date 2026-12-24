package rootedfs

import (
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Beneath reports whether path is root or lies below it, after both are
// cleaned. Nothing lies beneath a root that is not an absolute, printable path.
func Beneath(root, path string) bool {
	clean, err := syspath.NewAbs(filepath.Clean(root))
	return err == nil && claimrule.Beneath(clean.String(), filepath.Clean(path))
}
