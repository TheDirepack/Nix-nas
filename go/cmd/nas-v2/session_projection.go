package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runSessionProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("session-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	systemctl := flags.String("systemctl", "", "pinned systemctl executable")
	podmanBinary := flags.String("podman", "", "pinned Podman executable")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err == nil && len(raw) > statefile.MaxBytes {
		err = errors.New("effective session state exceeds its size limit")
	}
	var state appmodel.State
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	var network appmodel.Network
	if err == nil {
		err = json.Unmarshal(raw, &network)
	}
	if err == nil {
		var entries []podman.ProjectedSession
		entries, err = podman.ProjectSessions(state, network, *systemctl, *podmanBinary)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(entries)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
