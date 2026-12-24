package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func budgetServices(snapshot desiredstate.Snapshot) (map[string]unitplan.BudgetService, error) {
	document, err := snapshot.Document()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	var state struct {
		Services map[string]unitplan.BudgetService
	}
	return state.Services, json.Unmarshal(raw, &state)
}

func readDesiredBudget(desired, statePath string) (unitplan.Budget, error) {
	snapshot, err := desiredstate.Read(desired)
	if err != nil {
		return unitplan.Budget{}, err
	}
	services, invalid := budgetServices(snapshot)
	var previous unitplan.PreviousBudget
	if err := statefile.ReadDescriptor(statePath, &previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return unitplan.Budget{}, fmt.Errorf("invalid previous activation budget: %w", err)
	}
	budget, err := unitplan.CalculateBudget(services, previous)
	if invalid != nil || err != nil {
		// The compiler refuses these files with its own message. That has to
		// happen under the guard, which then restores the ones before them.
		budget, err = unitplan.CalculateBudget(nil, previous)
		budget.TransactionSeconds = appmodel.GuardLimitSeconds
	}
	budget.DesiredSHA256 = snapshot.Revision()
	return budget, err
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
		budget, err = readDesiredBudget(*desired, *state)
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
