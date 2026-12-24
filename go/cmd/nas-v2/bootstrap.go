package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func runSeed(args []string, stdout, stderr io.Writer) int {
	var options editor.SeedOptions
	flags := flag.NewFlagSet("seed", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.Desired, "desired", "", "desired authority directory")
	flags.StringVar(&options.Source, "seed", "", "baseline seed YAML file")
	flags.StringVar(&options.Group, "group", "", "group that may read the new authority")
	flags.StringVar(&options.Schema, "schema", "", "V3 JSON Schema file")
	flags.StringVar(&options.Platform, "platform", "", "platform capabilities file")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	paths := []string{options.Desired, options.Source, options.Schema}
	for _, value := range paths {
		if _, err := syspath.NewAbs(value); err != nil {
			fmt.Fprintf(stderr, "nas-v2 seed: %v\n", err)
			return 2
		}
	}
	result, err := editor.Seed(options)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 seed: %v\n", err)
		return 2
	}
	return 0
}
