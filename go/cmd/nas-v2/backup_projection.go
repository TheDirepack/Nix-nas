package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runBackupProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("backup-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	native := flags.String("native-dump", "", "resolve only the preparation job for this resource")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err == nil && len(raw) > statefile.MaxBytes {
		err = errors.New("effective backup state exceeds its size limit")
	}
	var state appbackup.State
	if err == nil {
		state, err = appbackup.Decode(raw)
	}
	if err == nil {
		var result any
		if *native != "" {
			result, err = state.ResolveNativeDump(*native)
		} else {
			result, err = appbackup.Project(state)
		}
		if err == nil {
			err = json.NewEncoder(stdout).Encode(result)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
