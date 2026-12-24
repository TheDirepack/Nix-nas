package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
)

func runPodmanNetworks(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("podman-networks", flag.ContinueOnError)
	flags.SetOutput(stderr)
	firewalld := flags.Bool("firewalld", true, "firewalld policy is active for this transaction")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	state, err := appmodel.ReadNetwork(input)
	if err == nil {
		var result []podman.NetworkUnit
		result, err = podman.ProjectNetworks(state, *firewalld)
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
