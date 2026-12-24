package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/guard"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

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
	if fields, ok := result.(map[string]any); ok && flags.Arg(0) == "fired" && fields["state"] == guard.Failed {
		return 1
	}
	return 0
}
