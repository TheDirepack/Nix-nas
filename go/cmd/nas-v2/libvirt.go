package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/libvirt"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runVM(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "vm-start" && args[0] != "vm-stop") {
		fmt.Fprintln(stderr, "usage: nas-v2 {vm-start|vm-stop} --config FILE")
		return 2
	}
	flags := flag.NewFlagSet("nas-v2 "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the generated VM descriptor")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *path == "" || flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	vm := libvirt.Descriptor{ShutdownTimeoutSeconds: 180}
	err := statefile.ReadDescriptor(*path, &vm)
	if err == nil {
		err = vm.Validate()
	}
	if err == nil {
		if args[0] == "vm-start" {
			_, err = vm.Command(ctx, "create", vm.XML)
		} else {
			err = vm.Stop(ctx)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 %s: %v\n", args[0], err)
		return 2
	}
	return 0
}
