package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/caddy"
	"github.com/TheDirepack/Nix-nas/go/internal/libvirt"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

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
	content, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err == nil && len(content) > statefile.MaxBytes {
		err = errors.New("generated validation input exceeds its size limit")
	}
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
