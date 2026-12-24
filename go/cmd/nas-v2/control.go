package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/control"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
)

const controlUsage = `usage: nas-managed-services-control COMMAND

  status                                           show modes and native state
  reconcile                                        apply the desired state
  document                                         print the desired state and its revision
  set SERVICE MODE                                 change one service mode
  replace-document FILE REVISION [APPLICATION]     replace the YAML of one application
  replace-json-document FILE REVISION [APPLICATION]
                                                   replace one application, or everything, from JSON
  review-document FILE REVISION [APPLICATION]
  review-json-document FILE REVISION [APPLICATION]
                                                   check a replacement without saving it and list
                                                   the exposure and the rights that it adds
  remove-application REVISION APPLICATION          remove one application file
  split REVISION                                   give each service its own file

FILE can be - for standard input. Exit status 3 means that the desired state may
have changed although the command failed; after status 1 it is unchanged.`

func runManagedControl(ctx context.Context, args []string, input io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, controlUsage)
		return 0
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, controlUsage)
		return 2
	}
	arguments, known := control.Commands[args[0]]
	if !known || len(args) < arguments.Min || len(args) > arguments.Max {
		fmt.Fprintln(stderr, controlUsage)
		return 2
	}
	if arguments.Revision != 0 && !inputrule.Exact(args[arguments.Revision], inputrule.LowerHex, 64) {
		fmt.Fprintln(stderr, "revision must be a lowercase SHA-256 digest")
		return 2
	}
	result, err := control.Installed().Command(ctx, args, input)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-managed-services-control: %v\n", err)
		if errors.As(err, new(editor.UncertainError)) {
			return 3
		}
		return 1
	}
	return 0
}
