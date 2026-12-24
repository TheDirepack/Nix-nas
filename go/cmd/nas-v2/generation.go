package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/generation"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runGeneration(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("generation", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("root", "", "generation root")
	path := flags.String("path", "", "one generation, or for select the link that names it")
	current := flags.String("current", "", "current generation link")
	revision := flags.String("revision", "", "desired Git revision")
	readerGroup := flags.String("reader-group", "", "reader group for sealed files")
	retain := flags.Int("retain", 3, "number of generations to retain")
	if len(args) == 0 || flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return 2
	}
	if (args[0] == "allocate" || args[0] == "prune") && *root == "" ||
		(args[0] == "discard" || args[0] == "seal" || args[0] == "select") && *path == "" ||
		(args[0] == "prune" || args[0] == "discard" || args[0] == "select") && *current == "" {
		fmt.Fprintln(stderr, "missing paths for V2 generation operation")
		return 2
	}

	var result any
	var err error
	switch args[0] {
	case "allocate":
		result, err = generation.Reserve(*root, *revision)
	case "publish":
		var publication generation.Publication
		err = statefile.DecodeDescriptor(io.LimitReader(input, 1<<20), &publication)
		if err == nil {
			result, err = publication.Publish(nascommon.FsyncDirectory)
		}
	case "prune":
		result, err = generation.Prune(*root, *current, *retain, nil)
	case "discard":
		err = generation.Discard(*path, *current)
	case "select":
		// Record the generation of one link in another one.
		var selected string
		if selected, err = generation.Selected(*path, true); err == nil {
			if selected, err = filepath.Rel(filepath.Dir(*current), selected); err == nil {
				err = statefile.ReplaceLink(*current, selected, nascommon.FsyncDirectory)
			}
		}
	case "seal":
		var gid int
		gid, err = generation.ReaderGID(*readerGroup)
		if err == nil {
			err = generation.Seal(*path, gid)
		}
	default:
		fmt.Fprintln(stderr, "invalid V2 generation operation")
		return 2
	}
	if outcome.IsCommitted(err) {
		fmt.Fprintf(stderr, "warning: %v\n", err)
		err = nil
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
