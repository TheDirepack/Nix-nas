package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/caddy"
	"github.com/TheDirepack/Nix-nas/go/internal/libvirt"
	"github.com/TheDirepack/Nix-nas/go/internal/projection"
)

func runSystemdValidation(ctx context.Context, args []string, input io.Reader, stderr io.Writer) int {
	flags := flag.NewFlagSet("systemd-validate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var tools projection.ValidationTools
	flags.StringVar(&tools.Analyzer, "analyzer", "", "pinned systemd-analyze executable")
	flags.StringVar(&tools.Quadlet, "quadlet", "", "pinned Quadlet generator executable")
	flags.StringVar(&tools.Libvirt, "libvirt", "", "pinned virt-xml-validate executable")
	quadletOnly := flags.Bool("quadlet-only", false, "validate Quadlet definitions with the generator in dry-run mode")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	var files map[string][]byte
	err := readState(input, "generated systemd validation input", &files)
	if err == nil && files == nil {
		err = errors.New("generated systemd validation input must be a file map")
	}
	if err == nil {
		for path := range files {
			if strings.ContainsAny(path, "\x00\n\r") {
				err = errors.New("generated systemd validation path contains a forbidden control character")
				break
			}
		}
	}
	if err == nil {
		err = projection.VerifySystemd(ctx, tools, files, *quadletOnly)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runNativeValidation(ctx context.Context, command string, args []string, input io.Reader, stderr io.Writer) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	binary := flags.String("binary", "", "absolute path to the native validator")
	hostname := flags.String("lan-host", "nas.local", "appliance hostname")
	policyPath := flags.String("proxy-policy", "", "installed Caddy proxy policy")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *binary == "" {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "native validator requires --binary and accepts no positional arguments")
			return 2
		}
		return 0
	}
	var shared []byte
	if command == "caddy-validate" {
		var err error
		shared, err = os.ReadFile(*policyPath) // #nosec G304 G703 -- caller-selectable installed proxy policy, like caddy-project
		if err != nil {
			fmt.Fprintf(stderr, "read Caddy proxy policy: %v\n", err)
			return 1
		}
	}
	content, err := readBounded(input, "generated validation input")
	if err == nil {
		if command == "caddy-validate" {
			err = caddy.Validate(ctx, *binary, *hostname, shared, content)
		} else {
			err = libvirt.Validate(ctx, *binary, content)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
