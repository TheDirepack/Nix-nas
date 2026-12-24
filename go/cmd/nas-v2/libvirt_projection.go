package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/libvirt"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runVMProject(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 vm-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	id := flags.String("service", "", "identifier in the effective V2 document on stdin")
	root := flags.String("app-root", "/var/lib/nas-control/apps", "managed application source root")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *id == "" || flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	var effective libvirt.State
	err := statefile.DecodeDescriptor(stdin, &effective)
	if err == nil {
		var result libvirt.Domain
		result, err = libvirt.Project(effective, *id, *root)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(result)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 vm-project: %v\n", err)
		return 2
	}
	return 0
}
