package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/apply"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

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
