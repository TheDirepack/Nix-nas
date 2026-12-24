package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/readiness"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runReadiness(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 readiness", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the generated readiness descriptor")
	systemctl := flags.String("systemctl", "systemctl", "systemctl executable")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(stdout)
			flags.PrintDefaults()
			return 0
		}
		return 2
	}
	if *path == "" || *systemctl == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 readiness --config FILE [--systemctl FILE]")
		return 2
	}
	descriptor := &readiness.Descriptor{TimeoutSeconds: 60, IntervalMilliseconds: 500}
	err := statefile.ReadDescriptor(*path, &descriptor)
	switch {
	case err != nil:
		err = fmt.Errorf("unable to read readiness descriptor: %w", err)
	case descriptor == nil:
		err = errors.New("readiness descriptor must be an object")
	default:
		err = descriptor.Wait(ctx, *systemctl)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 readiness: %v\n", err)
		return 2
	}
	return 0
}
