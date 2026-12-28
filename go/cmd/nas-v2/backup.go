package main

import (
	"context"
	"encoding/json"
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
	flags.StringVar(&runtime.Paths, "paths", "/run/nas-control/backup-paths.json", "prepared paths")
	flags.StringVar(&runtime.State, "state", "/var/lib/nas-backup/runtime-state.json", "pending backup operations")
	flags.StringVar(&runtime.Staging, "staging-root", appbackup.StagingPath, "native-dump staging directory")
	flags.StringVar(&runtime.StorageTools, "storage-tools", "", "pinned storage tool directories")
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

func runBackupRecoverySet(ctx context.Context, argv []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("backup-recovery-set", flag.ContinueOnError)
	flags.SetOutput(stderr)
	set := appbackup.NewRecoverySet()
	var sources appbackup.RecoverySources
	output := flags.String("output", "", "recovery set to write")
	flags.StringVar(&sources.System, "system", "/run/current-system", "link to the running system generation")
	flags.StringVar(&sources.Plan, "plan", "/run/nas-control/plan.json", "plan of the applied desired state")
	flags.StringVar(&sources.Inventory, "inventory", "/run/nas-control/backup-resources.json", "compiled backup inventory")
	flags.StringVar(&sources.State, "state", "/var/lib/nas-backup/runtime-state.json", "what this backup run prepared")
	flags.StringVar(&sources.Podman, "podman", "", "pinned Podman executable, which names the image builds")
	flags.StringVar(&set.Host.Name, "host-name", "", "name of this host")
	flags.StringVar(&set.Host.ID, "host-id", "", "networking.hostId of this host")
	flags.StringVar(&set.System.Version, "version", "", "version of the appliance")
	part := func(live bool) func(string) error {
		return func(value string) error { return set.AddPart(value, live) }
	}
	flags.Func("part", "NAME=PATH of a file or directory that this run made (repeatable)", part(false))
	flags.Func("live", "NAME=PATH of a file that can change during the backup (repeatable)", part(true))
	if err := flags.Parse(argv); err != nil {
		return 2
	}
	if flags.NArg() != 0 || *output == "" || len(set.Parts) == 0 {
		fmt.Fprintln(stderr, "nas-v2-backup-recovery-set: --output and at least one --part or --live are required, without other arguments")
		return 2
	}
	if err := set.Write(ctx, *output, sources); err != nil {
		fmt.Fprintf(stderr, "nas-v2-backup-recovery-set: %v\n", err)
		return 1
	}
	return 0
}

func runBackupVerify(ctx context.Context, argv []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("backup-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inventory := flags.String("inventory", "/run/nas-control/backup-resources.json", "compiled backup inventory")
	root := flags.String("restore-root", "", "restore directory")
	sqlite := flags.String("sqlite", "", "pinned sqlite3 executable")
	postgres := flags.String("pg-restore", "", "pinned pg_restore executable")
	recoverySet := flags.String("recovery-set", "", "restored recovery set to compare with the restored files")
	var dumps []string
	flags.Func("dump", "directory with database copies of the appliance (repeatable)", func(value string) error {
		path, err := statefile.SafePath(value, "dump directory")
		dumps = append(dumps, path)
		return err
	})
	if err := flags.Parse(argv); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, location := range []*string{root, inventory} {
		path, err := statefile.SafePath(*location, "backup inventory and restore root")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		*location = path
	}
	result, err := appbackup.Verify(ctx, *inventory, *root, *sqlite, *postgres, *recoverySet, dumps)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2-backup-verify: %v\n", err)
		return 2
	}
	return 0
}

// runBackupTree shows the prepared paths and the arguments below one directory.
func runBackupTree(argv []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("backup-tree", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("root", "", "directory of the tree")
	prepared := flags.String("paths", "", "paths that backup-prepare listed")
	remove := flags.Bool("remove", false, "unmount the tree")
	if err := flags.Parse(argv); err != nil {
		return 2
	}
	for _, value := range append([]string{*root}, flags.Args()...) {
		if _, err := statefile.SafePath(value, "path of the backup tree"); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	var err error
	if *remove {
		err = appbackup.RemoveTree(*root)
	} else {
		err = appbackup.BuildTree(*root, *prepared, flags.Args(), func(path string) {
			fmt.Fprintf(stderr, "Nothing to back up at %s\n", path)
		})
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2-backup-tree: %v\n", err)
		return 1
	}
	return 0
}
