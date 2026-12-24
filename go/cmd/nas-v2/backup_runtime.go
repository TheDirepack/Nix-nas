package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runBackupRuntime(ctx context.Context, command string, argv []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var runtime appbackup.Runtime
	flags.StringVar(&runtime.Inventory, "inventory", "/run/nas-control/backup-resources.json", "compiled backup inventory")
	flags.StringVar(&runtime.Paths, "paths", "/run/nas-control/restic-v2-runtime-paths", "prepared Restic list")
	flags.StringVar(&runtime.State, "state", "/var/lib/nas-backup/runtime-state.json", "pending backup operations")
	flags.StringVar(&runtime.Staging, "staging-root", appbackup.StagingPath, "native-dump staging directory")
	flags.StringVar(&runtime.ZFS, "zfs", "", "pinned ZFS executable")
	flags.StringVar(&runtime.Systemctl, "systemctl", "", "pinned systemctl executable")
	if err := flags.Parse(argv); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, value := range []*string{&runtime.Inventory, &runtime.Paths, &runtime.State, &runtime.Staging} {
		safe, err := statefile.SafePath(*value, "backup runtime path")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		*value = safe
	}
	err := os.MkdirAll(filepath.Dir(runtime.State), 0o700)
	if err == nil {
		err = runtime.Run(ctx, command, stdout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2-backup-runtime: %v\n", err)
		return 2
	}
	return 0
}
