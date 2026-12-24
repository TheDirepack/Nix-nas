package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runPortal(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("portal-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	var state projection.PortalState
	raw, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err != nil || len(raw) > statefile.MaxBytes || json.Unmarshal(raw, &state) != nil {
		fmt.Fprintln(stderr, "invalid portal projection input")
		return 1
	}
	result, err := projection.ProjectPortal(state)
	if err == nil {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
