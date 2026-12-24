package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unittext"
)

func runSystemdProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("systemd-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var options projection.Options
	flags.StringVar(&options.Output, "output-dir", "", "root for generated systemd file destinations")
	flags.StringVar(&options.AppRoot, "app-root", "/var/lib/nas-control/apps", "root of managed application sources")
	flags.StringVar(&options.Runner, "runner", "", "pinned V2 executable inside generated units")
	flags.StringVar(&options.Systemctl, "systemctl", "", "pinned systemctl executable")
	flags.StringVar(&options.Virsh, "virsh", "", "pinned virsh executable")
	flags.StringVar(&options.Podman, "podman", "", "pinned Podman executable")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, directory := range []*string{&options.Output, &options.AppRoot} {
		path, err := unittext.Executable(*directory, "systemd projection directory")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		*directory = path
	}
	raw, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err == nil && len(raw) > statefile.MaxBytes {
		err = errors.New("effective systemd state exceeds its size limit")
	}
	if err == nil {
		var projected projection.Systemd
		projected, err = projection.ProjectSystemd(raw, options)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(projected)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
