// Command nas-backup-status reports and records Restic recovery backup state.
package main

import (
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
)

func main() {
	os.Exit(backupstatus.Run(os.Args[1:], os.Environ(), os.Stdout, os.Stderr))
}
