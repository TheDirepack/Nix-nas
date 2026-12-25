// Command nas-disk-test is the program of nas-disk-test@.service. It erases a new
// disk and tests all of it.
package main

import (
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/disks"
)

func main() { os.Exit(disks.Test(os.Args[1:], os.Stderr)) }
