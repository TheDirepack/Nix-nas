package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/control"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/history"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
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
		flags.Usage = func() {
			fmt.Fprintln(stderr, "Validate the desired document against the schema and semantic rules. A platform inventory also enables unit projection checks.")
			flags.PrintDefaults()
		}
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
	if conflicting {
		fmt.Fprintln(stderr, "invalid arguments: --platform and --no-platform are mutually exclusive")
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "invalid arguments: unexpected positional arguments %q\n", flags.Args())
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

func runHistory(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var versions history.History
	var request history.Request
	flags := flag.NewFlagSet("history", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&versions.Authority, "authority", inputrule.DefaultAuthority, "desired-state authority")
	flags.StringVar(&versions.Repository, "repository", "/var/lib/nas-control/config-history.git", "bare Git history repository")
	flags.StringVar(&versions.Git, "git-bin", "git", "Git executable")
	flags.StringVar(&request.Commit, "commit", "", "revision to mark or acknowledge")
	flags.StringVar(&request.Failed, "failed-commit", "", "revision that failed reconciliation")
	flags.StringVar(&request.Attempted, "attempted", "", "digest of the files that failed reconciliation")
	flags.StringVar(&request.Message, "message", "", "commit message")
	flags.StringVar(&request.Pending, "pending", "", "reconciliation pending marker")
	flags.IntVar(&request.LockFD, "lock-fd", -1, "inherited authority lock descriptor")
	if flags.Parse(args) != nil || flags.NArg() == 0 {
		return 2
	}
	request.Action = flags.Arg(0)
	if flags.Parse(flags.Args()[1:]) != nil || flags.NArg() != 0 {
		return 2
	}
	for _, path := range []string{versions.Authority, versions.Repository} {
		if !filepath.IsAbs(path) || filepath.Clean(path) == "/" || !nativerule.SafeDirectiveValue(path) {
			fmt.Fprintln(stderr, "invalid V2 history path")
			return 2
		}
	}
	if request.Action == "ack-pending" && (request.Commit == "" || !filepath.IsAbs(request.Pending) || !nativerule.SafeDirectiveValue(request.Pending)) {
		fmt.Fprintln(stderr, "ack-pending requires --commit and --pending")
		return 2
	}
	result, err := versions.Perform(ctx, request)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 history: %v\n", err)
		return 1
	}
	return 0
}

func runEditor(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("editor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var options compiler.Options
	flags.StringVar(&options.Spec, "authority", inputrule.DefaultAuthority, "desired-state authority")
	flags.StringVar(&options.Schema, "schema", "/etc/nas-control/managed-services-v3.schema.json", "V3 schema path")
	flags.StringVar(&options.Platform, "platform", "", "platform capability file")
	expected := flags.String("revision", "", "expected authority SHA-256")
	application := flags.String("application", "", "application file to edit")
	effectivePath := flags.String("effective", "", "last generated effective model")
	if len(args) == 0 || flags.Parse(args[1:]) != nil || flags.NArg() != 0 || !filepath.IsAbs(options.Spec) {
		return 2
	}
	var result map[string]any
	var err error
	switch args[0] {
	case "document":
		result, err = editor.Inspect(options.Spec, options.Schema)
	case "status":
		result, err = editor.Status(options.Spec, options.Schema, *effectivePath)
	case "set-modes":
		var modes map[string]string
		if err = statefile.DecodeDescriptor(io.LimitReader(input, 16<<20), &modes); err == nil && modes != nil {
			result, err = editor.EditModes(modes, options)
		} else if err == nil {
			err = errors.New("service modes must be a JSON object")
		}
	case "replace-yaml", "replace-json":
		result, err = editor.Replace(input, options, editor.Input{Revision: *expected, Application: *application, JSON: args[0] == "replace-json"})
	case "remove-application":
		result, err = editor.RemoveApplication(options, *expected, *application)
	case "split":
		result, err = editor.Split(options, *expected)
	default:
		err = errors.New("unknown editor action")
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

const controlUsage = `usage: nas-managed-services-control COMMAND

  status                                           show modes and native state
  reconcile                                        apply the desired state
  document                                         print the desired state and its revision
  set SERVICE MODE                                 change one service mode
  replace-document FILE REVISION [APPLICATION]     replace the YAML of one application
  replace-json-document FILE REVISION [APPLICATION]
                                                   replace one application, or everything, from JSON
  review-document FILE REVISION [APPLICATION]
  review-json-document FILE REVISION [APPLICATION]
                                                   check a replacement without saving it and list
                                                   the exposure and the rights that it adds
  remove-application REVISION APPLICATION          remove one application file
  review-data [RESOURCE DIRECTORY]                 compare the data of a restored backup with the
                                                   applied application, or without arguments say
                                                   which data is in use after the last restore
  restore-data RESOURCE DIRECTORY [--accept-mismatch]
                                                   put a copy of that data in use and keep the
                                                   present data; another version of the
                                                   application is refused unless you accept it
  check-updates [--automatic]                      look for newer images of the applications, and
                                                   install them where the desired state allows it
  update-application APPLICATION [--major]         start the newer images on a copy of the data; the
                                                   previous version returns when they do not work
  split REVISION                                   give each service its own file

FILE can be - for standard input. Exit status 3 means that the desired state may
have changed although the command failed; after status 1 it is unchanged.`

func runManagedControl(ctx context.Context, args []string, input io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, controlUsage)
		return 0
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, controlUsage)
		return 2
	}
	arguments, known := control.Commands[args[0]]
	if !known || len(args) < arguments.Min || len(args) > arguments.Max || !control.OptionArguments(args) {
		fmt.Fprintln(stderr, controlUsage)
		return 2
	}
	if arguments.Revision != 0 && !inputrule.Exact(args[arguments.Revision], inputrule.LowerHex, 64) {
		fmt.Fprintln(stderr, "revision must be a lowercase SHA-256 digest")
		return 2
	}
	result, err := control.Installed().Command(ctx, args, input)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-managed-services-control: %v\n", err)
		if errors.As(err, new(editor.UncertainError)) {
			return 3
		}
		return 1
	}
	return 0
}
