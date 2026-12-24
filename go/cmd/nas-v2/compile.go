package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func runOffline(command string, args []string, input io.Reader, stdout, stderr io.Writer) int {
	options := compiler.InstalledOptions()
	flags := flag.NewFlagSet("nas-v2 "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	fromStdin := command == "compile-snapshot" || command == "validate-snapshot"
	if fromStdin {
		options.Spec = ""
	}
	flags.StringVar(&options.Spec, "spec", options.Spec, "path to desired YAML or a directory of documents")
	flags.StringVar(&options.Schema, "schema", options.Schema, "path to the V3 JSON Schema")
	flags.StringVar(&options.Platform, "platform", options.Platform, "path to the platform capability inventory")
	flags.StringVar(&options.Output, "output", "", "output JSON file")
	var sources bool
	var appRoot string
	if command == "validate" {
		flags.BoolVar(&sources, "sources", false, "also check the Quadlet, Compose and VM sources")
		flags.StringVar(&appRoot, "app-root", appspec.AppRoot, "root of per-service source directories")
	}
	noPlatform := flags.Bool("no-platform", false, "compile without platform capabilities")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	conflicting := false
	if *noPlatform {
		flags.Visit(func(parsed *flag.Flag) {
			conflicting = conflicting || parsed.Name == "platform"
		})
		options.Platform = ""
	}
	if conflicting || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "invalid arguments: --platform and --no-platform are mutually exclusive")
		return 2
	}
	var document map[string]any
	var revision string
	var err error
	if options.Spec == "" {
		var raw []byte
		if raw, err = appspec.ReadYAML(input); err == nil {
			digest := sha256.Sum256(raw)
			revision = hex.EncodeToString(digest[:])
			document, err = appspec.Parse(raw)
		}
	} else {
		document, revision, err = compiler.ReadDocument(options.Spec)
	}
	var effective map[string]any
	if err == nil {
		effective, err = compiler.Compile(document, options, command != "validate-snapshot")
	}
	if err == nil && sources {
		err = projection.CheckSources(effective, appRoot)
	}
	if err == nil && command == "validate" && options.Platform != "" {
		err = projection.CheckUnits(effective, appRoot)
	}
	if err == nil {
		output := effective
		switch command {
		case "validate":
			output = map[string]any{"ok": true, "schemaVersion": effective["schemaVersion"], "review": appspec.Review(effective)}
		case "plan":
			output = appspec.Plan(effective)
		case "compile-snapshot":
			provenance := map[string]string{"desiredSha256": revision}
			effective["provenance"] = provenance
			plan := appspec.Plan(effective)
			plan["provenance"] = provenance
			output = map[string]any{"effective": effective, "plan": plan}
		}
		if options.Output == "" {
			encoder := json.NewEncoder(stdout)
			encoder.SetIndent("", "  ")
			err = encoder.Encode(output)
		} else {
			err = statefile.WriteJSON(options.Output, output, 0o600)
		}
	}
	if err != nil {
		details := map[string]any{"message": err.Error()}
		var documentErr *appspec.DocumentError
		if errors.As(err, &documentErr) {
			details["type"] = "ManagedServicesV2Error"
			details["code"] = documentErr.Code
			details["path"] = documentErr.Path
		}
		_ = json.NewEncoder(stderr).Encode(map[string]any{"ok": false, "error": details})
		return 2
	}
	return 0
}
