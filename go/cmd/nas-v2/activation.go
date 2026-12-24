package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/systemd"
)

func runActivationProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("activation-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	systemctl := flags.String("systemctl", "", "pinned systemctl executable")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err == nil && len(raw) > statefile.MaxBytes {
		err = errors.New("activation input exceeds its size limit")
	}
	var state systemd.ActivationInput
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	if err == nil {
		var units []systemd.ActivationUnits
		units, err = systemd.ProjectActivation(state, *systemctl)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(units)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
