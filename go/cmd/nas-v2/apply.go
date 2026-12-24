package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/apply"
)

func runManagedApply(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	options := apply.Installed()
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.Spec, "spec", options.Spec, "desired V2 authority")
	flags.StringVar(&options.Schema, "schema", options.Schema, "V3 schema")
	flags.StringVar(&options.Platform, "platform", options.Platform, "platform capability inventory")
	flags.StringVar(&options.Output.Effective, "output", options.Output.Effective, "effective state output")
	flags.StringVar(&options.History, "history-repository", options.History, "Git history of the desired state")
	flags.StringVar(&options.Git, "git-bin", options.Git, "pinned Git executable")
	noPlatform := flags.Bool("no-platform", false, "compile without platform capabilities")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "nas-v2 apply takes only options")
		return 2
	}
	if *noPlatform {
		conflict := false
		flags.Visit(func(value *flag.Flag) { conflict = conflict || value.Name == "platform" })
		if conflict {
			fmt.Fprintln(stderr, "--platform and --no-platform are mutually exclusive")
			return 2
		}
		options.Platform = ""
	}
	if options.Platform == "" {
		fmt.Fprintln(stderr, "nas-v2 apply requires a platform capability inventory: without one every requiresCapabilities check is skipped")
		return 2
	}
	if options.History == "" {
		fmt.Fprintln(stderr, "nas-v2 apply requires a history repository")
		return 2
	}
	for _, path := range append(options.Output.Paths(), &options.Spec, &options.Schema, &options.Systemd.AppRoot, &options.History) {
		absolute, err := filepath.Abs(*path)
		if err != nil {
			fmt.Fprintf(stderr, "invalid V2 path: %v\n", err)
			return 2
		}
		*path = absolute
	}
	runner, err := os.Executable()
	if err == nil {
		options.Systemd.Runner = cmp.Or(os.Getenv("NAS_V2_RUNNER_BIN"), runner)
		if group, defined := os.LookupEnv("NAS_V2_GENERATION_READER_GROUP"); defined {
			options.Group = group
		} else {
			options.Group = "caddy"
		}
		err = options.Run(ctx, stderr)
	}
	if err != nil {
		fmt.Fprintf(stderr, "V2 reconcile failed: %v\n", err)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(map[string]any{"ok": true, "command": "apply", "spec": options.Spec}); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
