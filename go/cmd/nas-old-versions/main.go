// Command nas-old-versions serves the page on which users find older versions of
// their files in the snapshots.
package main

import (
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/oldversions"
)

func main() {
	os.Exit(oldversions.Main(os.Args[1:], os.Stderr))
}
