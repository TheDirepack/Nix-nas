package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/firewalld"
)

func runFirewallProject(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("firewall-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	lan := flags.String("lan-zone", "public", "firewalld LAN zone")
	scope := flags.String("scope", "all", "output scope: all, remote, applications, or required")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	if !firewalld.SafeZone(*lan) {
		fmt.Fprintf(stderr, "unsafe firewalld LAN zone name %q\n", *lan)
		return 2
	}
	var result any
	var err error
	switch *scope {
	case "required":
		var state appmodel.Network
		state, err = appmodel.ReadNetwork(input)
		if err == nil {
			result, err = state.RequiresFirewall()
		}
	case "all", "remote", "applications":
		projection := firewalld.New()
		if *scope != "applications" {
			err = projection.AddAppliance(*lan)
		}
		if err == nil && *scope != "remote" {
			var state appmodel.Network
			state, err = appmodel.ReadNetwork(input)
			if err == nil {
				err = projection.AddApplications(state, *lan)
			}
		}
		result = projection.Manifest()
	default:
		err = errors.New("invalid firewall projection scope")
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
