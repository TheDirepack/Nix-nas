package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/systemd"
)

func runSourceWatch(ctx context.Context, args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("source-watches", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("app-root", "/var/lib/nas-control/apps", "managed application root")
	analyzer := flags.String("systemd-analyze", "", "verify generated watches using this analyzer")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	rootPath, err := syspath.NewAbs(*root)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	const maxInput = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(input, maxInput+1))
	var state struct {
		Services map[string]systemd.WatchedService
	}
	if err != nil || len(raw) > maxInput || json.Unmarshal(raw, &state) != nil || state.Services == nil {
		fmt.Fprintln(stderr, "invalid source-watch input")
		return 1
	}
	units, err := systemd.SourceWatches(rootPath.String(), state.Services, nil)
	if err == nil && *analyzer != "" {
		err = systemd.VerifySourceWatches(ctx, *analyzer, units)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(units)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
