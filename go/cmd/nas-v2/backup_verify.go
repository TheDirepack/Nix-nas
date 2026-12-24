package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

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
