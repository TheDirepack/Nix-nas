package rootedfs

import (
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
)

func Beneath(root, path string) bool {
	return claimrule.Beneath(filepath.Clean(root), filepath.Clean(path))
}
