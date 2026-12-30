package apply

import (
	"encoding/json"
	"errors"
	"fmt"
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

func ReadBudget(desired, statePath string) (unitplan.Budget, error) {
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
		// happen in the apply, whose rollback then restores the ones before them.
		budget, err = unitplan.CalculateBudget(nil, previous)
		budget.TransactionSeconds = appmodel.ApplyLimitSeconds
	}
	budget.DesiredSHA256 = snapshot.Revision()
	return budget, err
}
