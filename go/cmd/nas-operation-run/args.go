package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/oplockrule"
)

const prog = "nas-operation-run"

const usageText = `usage: nas-operation-run --action ACTION --class CLASS... -- COMMAND...
       nas-operation-run --class CLASS... --validate-current
       nas-operation-run --backup -- COMMAND...
`

type options struct {
	action             string
	classes            []string
	validateCurrent    bool
	forwardTermination bool
	backup             bool
	command            []string
}

func newFlags(opts *options) *flag.FlagSet {
	flags := flag.NewFlagSet(prog, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.action, "action", "", "operation `name` for diagnostics")
	flags.Func("class", "mutation `class`, repeatable: "+strings.Join(oplockrule.Classes(), ", "), func(value string) error {
		if !oplockrule.Known(value) {
			return fmt.Errorf("choose from %s", strings.Join(oplockrule.Classes(), ", "))
		}
		opts.classes = append(opts.classes, value)
		return nil
	})
	flags.BoolVar(&opts.validateCurrent, "validate-current", false, "check the inherited coordination token and run nothing")
	flags.BoolVar(&opts.forwardTermination, "forward-termination", false, "keep the lock while the child handles termination signals")
	flags.BoolVar(&opts.backup, "backup", false, "wait for a running update, restore or setup, then become the command and keep them out until it ends")
	return flags
}

// parseArgs reads the options before the command. It returns flag.ErrHelp for
// a help request.
func parseArgs(args []string) (options, error) {
	var opts options
	flags := newFlags(&opts)
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	opts.command = flags.Args()
	if opts.backup {
		if len(opts.classes) > 0 || opts.action != "" || opts.validateCurrent || opts.forwardTermination {
			return opts, errors.New("--backup does not accept another option")
		}
		if len(opts.command) == 0 {
			return opts, errors.New("a command is required after --")
		}
		return opts, nil
	}
	if len(opts.classes) == 0 {
		return opts, errors.New("--class is required")
	}
	return opts, nil
}

func printHelp(out io.Writer) {
	fmt.Fprint(out, usageText+"\nRun a command while holding the NAS appliance mutation lock.\n\n")
	flags := newFlags(&options{})
	flags.SetOutput(out)
	flags.PrintDefaults()
}
