package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
)

func runBackupRecoverySet(argv []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("backup-recovery-set", flag.ContinueOnError)
	flags.SetOutput(stderr)
	set := appbackup.NewRecoverySet()
	var sources appbackup.RecoverySources
	output := flags.String("output", "", "recovery set to write")
	flags.StringVar(&sources.System, "system", "/run/current-system", "link to the running system generation")
	flags.StringVar(&sources.Plan, "plan", "/run/nas-control/plan.json", "plan of the applied desired state")
	flags.StringVar(&sources.Inventory, "inventory", "/run/nas-control/backup-resources.json", "compiled backup inventory")
	flags.StringVar(&sources.State, "state", "/var/lib/nas-backup/runtime-state.json", "what this backup run prepared")
	flags.StringVar(&set.Host.Name, "host-name", "", "name of this host")
	flags.StringVar(&set.Host.ID, "host-id", "", "networking.hostId of this host")
	flags.StringVar(&set.System.Version, "version", "", "version of the appliance")
	part := func(live bool) func(string) error {
		return func(value string) error { return set.AddPart(value, live) }
	}
	flags.Func("part", "NAME=PATH of a file or directory that this run made (repeatable)", part(false))
	flags.Func("live", "NAME=PATH of a file that can change during the backup (repeatable)", part(true))
	if err := flags.Parse(argv); err != nil || flags.NArg() != 0 || *output == "" || len(set.Parts) == 0 {
		return 2
	}
	if err := set.Write(*output, sources); err != nil {
		fmt.Fprintf(stderr, "nas-v2-backup-recovery-set: %v\n", err)
		return 1
	}
	return 0
}
