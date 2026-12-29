// Command nas-storage is the one entry to the storage of the NAS: it locks,
// unlocks and creates the volume, guards its mount, and takes, checks and
// replicates its snapshots. Each unit and command asks at run time which
// backend the operator chose.
package main

import (
	"fmt"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
)

const usage = `usage: nas-storage lock | unlock | mount-existing | create-volume
       nas-storage export-recovery-key /absolute/output-file
       nas-storage mount-check | snapshot | scrub | snapshot-due | backup-luks-headers
       nas-storage replicate TARGET
       nas-storage check pool [--alert] | capacity | snapshots
`

func main() {
	if err := hardening.DisableDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "nas-storage: unable to disable process dumps:", err)
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
