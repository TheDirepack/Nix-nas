package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/nmstate"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runNMState(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 nmstate-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("effective", "", "path to the compiled effective state")
	binary := flags.String("nmstatectl", "nmstatectl", "nmstatectl executable")
	parent := flags.String("vlan-parent", "", "host VLAN interface")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *path == "" || *binary == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 nmstate-reconcile --effective FILE [--nmstatectl FILE] [--vlan-parent NAME]")
		return 2
	}
	var effective nmstate.State
	err := statefile.ReadDescriptor(*path, &effective)
	if err == nil {
		var result map[string]any
		result, err = nmstate.Reconcile(ctx, effective, *parent, *binary)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(result)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 nmstate-reconcile: %v\n", err)
		return 1
	}
	return 0
}
