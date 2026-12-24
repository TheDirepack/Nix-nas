package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/authentik"
)

func runBlueprint(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 authentik-blueprint {generate|publish|commit|record-convergence} [ARGS]")
		return 2
	}
	command := args[0]
	flags := flag.NewFlagSet("nas-v2 authentik-blueprint "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var effective, blueprint, manifest, next, host, source string
	var statusPath, phase string
	var exitCode int
	var observation authentik.Convergence
	switch command {
	case "generate", "commit":
		if command == "generate" {
			flags.StringVar(&effective, "effective", "", "compiled effective state")
			flags.StringVar(&blueprint, "blueprint", "", "staged blueprint output")
			flags.StringVar(&host, "public-host", "", "appliance hostname")
		}
		flags.StringVar(&manifest, "manifest", "", "applied object manifest")
		flags.StringVar(&next, "next-manifest", "", "staged object manifest")
	case "publish":
		flags.StringVar(&source, "source", "", "staged blueprint source")
		flags.StringVar(&blueprint, "blueprint", "", "live Authentik blueprint")
	case "record-convergence":
		flags.StringVar(&statusPath, "status", "", "durable convergence status file")
		flags.StringVar(&observation.Generation, "generation", "", "selected generation name")
		flags.IntVar(&observation.Attempt, "attempt", 0, "attempt in the bounded import run")
		flags.StringVar(&observation.Outcome, "outcome", "", "observed convergence outcome")
		flags.StringVar(&phase, "phase", "", "failed or superseded phase")
		flags.IntVar(&exitCode, "exit-code", 0, "phase exit code")
	default:
		fmt.Fprintln(stderr, "unknown Authentik blueprint operation")
		return 2
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	missing := command == "generate" && (effective == "" || blueprint == "" || host == "") ||
		(command == "generate" || command == "commit") && (manifest == "" || next == "" || manifest == next) ||
		command == "publish" && (source == "" || blueprint == "") ||
		command == "record-convergence" && (statusPath == "" || exitCode < 0 || exitCode > 255)
	if missing || flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	var err error
	switch command {
	case "generate":
		err = authentik.Generate(effective, blueprint, manifest, next, host)
	case "commit":
		err = authentik.Commit(next, manifest)
	case "publish":
		err = authentik.Publish(source, blueprint)
	case "record-convergence":
		err = authentik.RecordConvergence(statusPath, observation, phase, exitCode)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(map[string]bool{"ok": true})
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 authentik-blueprint: %v\n", err)
		return 1
	}
	return 0
}
