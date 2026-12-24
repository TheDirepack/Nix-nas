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
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func runQuadletProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("quadlet-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	service := flags.String("service", "", "V2 service ID")
	appRoot := flags.String("app-root", "/var/lib/nas-control/apps", "root of per-service source directories")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	root, err := syspath.NewAbs(*appRoot)
	var raw []byte
	if err == nil {
		raw, err = io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	}
	if err == nil && len(raw) > statefile.MaxBytes {
		err = errors.New("effective Quadlet state exceeds its size limit")
	}
	var state podman.QuadletInput
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	var network appmodel.Network
	if err == nil {
		err = json.Unmarshal(raw, &network)
	}
	if err == nil {
		var content string
		content, err = podman.RenderQuadlet(state, network, root.String(), *service)
		if err == nil {
			_, err = io.WriteString(stdout, content)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
