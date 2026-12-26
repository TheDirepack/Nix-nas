package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/TheDirepack/Nix-nas/go/internal/applyrule"
	"io"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/apply"
	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/authentik"
	"github.com/TheDirepack/Nix-nas/go/internal/generation"
	"github.com/TheDirepack/Nix-nas/go/internal/guard"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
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

func runApplyBudget(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("apply-budget", flag.ContinueOnError)
	flags.SetOutput(stderr)
	desired := flags.String("desired", "", "desired-state authority")
	state := flags.String("state", "", "previous reconciled state")
	output := flags.String("output", "", "publish the generated budget atomically")
	stdin := flags.Bool("document-stdin", false, "calculate a projection budget from a JSON document packet")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	var budget unitplan.Budget
	var err error
	switch {
	case *stdin && *desired == "" && *state == "":
		var packet struct {
			Document struct {
				Services map[string]unitplan.BudgetService
			}
			Previous unitplan.PreviousBudget
		}
		const maxInput = 64 << 20
		raw, readErr := io.ReadAll(io.LimitReader(input, maxInput+1))
		if readErr != nil || len(raw) > maxInput || json.Unmarshal(raw, &packet) != nil {
			err = errors.New("invalid apply budget input; services must be an object")
		} else {
			budget, err = unitplan.CalculateBudget(packet.Document.Services, packet.Previous)
		}
	case !*stdin && *desired != "" && *state != "":
		budget, err = apply.ReadBudget(*desired, *state)
	default:
		fmt.Fprintln(stderr, "apply-budget requires --desired and --state or --document-stdin")
		return 2
	}
	if err == nil {
		if *output == "" {
			err = json.NewEncoder(stdout).Encode(budget)
		} else {
			err = statefile.WriteJSON(*output, budget, 0o600)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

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
		result, err = generation.Prune(*root, *current, *retain)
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

func runGuardVerb(ctx context.Context, armed guard.Guard, args []string, stderr io.Writer) (any, error) {
	verb := args[0]
	switch verb {
	case "arm", "fired":
		flags := flag.NewFlagSet(verb, flag.ContinueOnError)
		flags.SetOutput(stderr)
		seconds, launcher := int(guard.MinimumRollbackSeconds), ""
		recoveryHook := false
		if verb == "arm" {
			flags.IntVar(&seconds, "timeout", 60, "guard timer in seconds")
			flags.StringVar(&launcher, "systemd-run", "", "pinned systemd-run executable")
		} else {
			flags.IntVar(&seconds, "rollback-timeout", guard.MinimumRollbackSeconds, "rollback budget in seconds")
			flags.BoolVar(&recoveryHook, "recovery-hook", false, "claim the rollback when no armed record exists (failure hook only)")
			flags.StringVar(&armed.ExpectedArmedAt, "armed-at", "", "arming attempt associated with the transient timer")
		}
		if err := flags.Parse(args[1:]); err != nil {
			return nil, err
		}
		rollback, err := guard.NormalizeCommand(flags.Args())
		if err != nil {
			return nil, err
		}
		if verb == "fired" {
			return armed.Fire(ctx, seconds, rollback, recoveryHook)
		}
		executable, err := os.Executable()
		if err != nil {
			return nil, err
		}
		return armed.Arm(ctx, seconds, launcher, executable, rollback)
	case "cancel", "collect", "status":
		if len(args) != 1 {
			return nil, fmt.Errorf("guard %s takes no arguments", verb)
		}
		switch verb {
		case "cancel":
			return armed.Cancel(ctx)
		case "collect":
			return armed.Collect(ctx)
		default:
			return armed.Status(ctx)
		}
	default:
		return nil, fmt.Errorf("unknown rollback guard action %q", verb)
	}
}

func runRollbackGuard(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("guard", flag.ContinueOnError)
	flags.SetOutput(stderr)
	unit := flags.String("unit", guard.DefaultUnit, "guard unit")
	systemctl := flags.String("systemctl", "", "pinned systemctl executable")
	directory := flags.String("state-dir", guard.DefaultDirectory, "guard state directory")
	if err := flags.Parse(args); err != nil || flags.NArg() == 0 {
		return 2
	}
	armed, err := guard.Open(*unit, *directory, *systemctl)
	// The timer that fires does not ask systemd for anything.
	if err == nil && flags.Arg(0) != "fired" {
		_, err = statefile.SafePath(*systemctl, "guard systemctl executable")
	}
	var result any
	if err == nil {
		result, err = runGuardVerb(ctx, *armed, flags.Args(), stderr)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 guard: %v\n", err)
		return 1
	}
	if fields, ok := result.(map[string]any); ok && flags.Arg(0) == "fired" && fields["state"] == applyrule.RollbackFailed {
		return 1
	}
	return 0
}

func runBlueprint(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 authentik-blueprint {prepare|generate|publish|commit|record-convergence} [ARGS]")
		return 2
	}
	command := args[0]
	flags := flag.NewFlagSet("nas-v2 authentik-blueprint "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var effective, blueprint, manifest, next, host, source, signInKey, secrets, agentSettings string
	var statusPath, phase string
	var exitCode int
	var observation authentik.Convergence
	switch command {
	case "prepare", "generate", "commit":
		if command != "commit" {
			flags.StringVar(&effective, "effective", "", "compiled effective state")
			flags.StringVar(&blueprint, "blueprint", "", "staged blueprint output")
			flags.StringVar(&host, "public-host", "", "appliance hostname")
			flags.StringVar(&signInKey, "sign-in-key", filepath.Join(appmodel.SignInDirectory, "key"), "key of the application sign-ins")
			flags.StringVar(&secrets, "secrets", "", "private output with the variables of the blueprint")
		}
		if command == "generate" {
			flags.StringVar(&agentSettings, "agents", "", "settings of the MCP clients")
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
	generates := command == "prepare" || command == "generate"
	missing := generates && (effective == "" || blueprint == "" || host == "" || secrets == "") ||
		(generates || command == "commit") && (manifest == "" || next == "" || manifest == next) ||
		command == "publish" && (source == "" || blueprint == "") ||
		command == "record-convergence" && (statusPath == "" || exitCode < 0 || exitCode > 255)
	if missing || flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	var err error
	switch command {
	case "prepare":
		err = authentik.Prepare(effective, blueprint, manifest, next, host, signInKey, secrets)
	case "generate":
		err = authentik.Generate(effective, blueprint, manifest, next, host, signInKey, secrets, agentSettings)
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
