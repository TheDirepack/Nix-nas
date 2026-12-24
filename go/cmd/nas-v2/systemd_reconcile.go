package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/reconcile"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func runSystemdReconcile(ctx context.Context, argv []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("systemd-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var args reconcile.Args
	flags.StringVar(&args.Manifest, "manifest", "", "generated systemd manifest")
	flags.StringVar(&args.State, "state", "/run/nas-control/systemd-reconciled.json", "reconciled state file")
	flags.StringVar(&args.Projection, "projection-root", "", "selected systemd generation")
	flags.StringVar(&args.Systemd, "systemd-runtime-dir", "/run/systemd/system", "systemd runtime directory")
	flags.StringVar(&args.Quadlet, "quadlet-runtime-dir", "/run/containers/systemd", "Quadlet runtime directory")
	flags.StringVar(&args.Systemctl, "systemctl", "", "pinned systemctl executable")
	if err := flags.Parse(argv); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, path := range []*string{&args.Manifest, &args.State, &args.Projection, &args.Systemd, &args.Quadlet, &args.Systemctl} {
		safe, err := syspath.NewAbs(*path)
		if err != nil {
			fmt.Fprintf(stderr, "systemd reconcile requires absolute safe paths: %v\n", err)
			return 2
		}
		*path = safe.String()
	}
	result, err := reconcile.Run(ctx, args, statefile.WritePrivate)
	for _, id := range slices.Sorted(maps.Keys(result.Skipped)) {
		fmt.Fprintf(stderr, "nas-v2-systemd-reconcile: application %q was left out: %s\n", id, result.Skipped[id])
	}
	for _, failure := range result.Failed {
		fmt.Fprintf(stderr, "nas-v2-systemd-reconcile: not started after the boot: %s\n", failure)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2-systemd-reconcile: %v\n", err)
		return 2
	}
	return 0
}
