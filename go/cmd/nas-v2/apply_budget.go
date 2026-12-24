package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

type budgetService struct {
	Enabled      *bool
	Runtime      struct{ Type string }
	Dependencies []struct{ Service, Condition string }
	Readiness    *struct{ TimeoutSeconds *int64 }
	Workload     struct{ Schedules []json.RawMessage }
}

func (service budgetService) probeSeconds() int64 {
	if service.Readiness == nil || service.Readiness.TimeoutSeconds == nil {
		return 70
	}
	return *service.Readiness.TimeoutSeconds + 10
}

type budgetPrevious struct {
	OwnedUnits               []json.RawMessage
	ActivationTimeoutSeconds *int64
}

type applyBudget struct {
	CommandSeconds     int64  `json:"commandSeconds"`
	TransactionSeconds int64  `json:"transactionSeconds"`
	DesiredSHA256      string `json:"desiredSha256,omitempty"`
}

func dependencyCost(services map[string]budgetService, root string) int64 {
	var cost int64
	visited := make(map[string]bool)
	gates := make(map[string]bool)
	pending := []string{root}
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		service, present := services[name]
		if !present || visited[name] {
			continue
		}
		visited[name] = true
		switch service.Runtime.Type {
		case "python":
			cost += appmodel.PythonBuildSeconds
		case "oci", "compose", "quadlet":
			cost += appmodel.ContainerStartSeconds
		}
		for _, edge := range service.Dependencies {
			if edge.Condition == "" || edge.Condition == "ready" {
				gates[edge.Service] = true
			}
			pending = append(pending, edge.Service)
		}
	}
	cost += appmodel.MinimumActivationSeconds * int64(len(visited))
	for name := range gates {
		if service, present := services[name]; present {
			cost += service.probeSeconds()
		}
	}
	return cost
}

func calculateApplyBudget(services map[string]budgetService, previous budgetPrevious) (applyBudget, error) {
	const maxSeconds = math.MaxInt64/int64(time.Second) - 30
	previousCommand := int64(appmodel.MinimumActivationSeconds)
	if previous.ActivationTimeoutSeconds != nil {
		previousCommand = *previous.ActivationTimeoutSeconds
	}
	priorUnits := int64(len(previous.OwnedUnits))
	if previousCommand < appmodel.MinimumActivationSeconds || previousCommand > maxSeconds ||
		priorUnits > maxSeconds/(previousCommand+appmodel.MinimumActivationSeconds) {
		return applyBudget{}, errors.New("invalid previous activation budget")
	}
	var total, probes, schedules int64
	command := int64(appmodel.MinimumActivationSeconds)
	services = maps.Clone(services)
	maps.DeleteFunc(services, func(_ string, service budgetService) bool { return !appmodel.Enabled(service.Enabled) })
	for _, service := range services {
		if service.Readiness != nil {
			seconds := service.probeSeconds()
			if seconds < 11 || seconds > 3610 {
				return applyBudget{}, errors.New("invalid service readiness timeout for apply budgeting")
			}
			probes += seconds
		}
		schedules += int64(len(service.Workload.Schedules))
	}
	for name := range services {
		cost := dependencyCost(services, name)
		total += cost
		if total > maxSeconds/2 {
			return applyBudget{}, errors.New("desired apply budget exceeds the supported duration")
		}
		if cost > command {
			command = cost
		}
	}
	transaction := int64(300) + 2*total + appmodel.MinimumActivationSeconds*(priorUnits+2*schedules) +
		command + 2*probes + priorUnits*previousCommand
	command = max(command+probes, previousCommand)
	transaction = min(transaction, max(appmodel.GuardLimitSeconds, 600+2*command))
	if transaction > maxSeconds {
		return applyBudget{}, errors.New("desired apply budget exceeds the supported duration")
	}
	return applyBudget{CommandSeconds: command, TransactionSeconds: transaction}, nil
}

func budgetServices(snapshot desiredstate.Snapshot) (map[string]budgetService, error) {
	document, err := snapshot.Document()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	var state struct{ Services map[string]budgetService }
	return state.Services, json.Unmarshal(raw, &state)
}

func readDesiredBudget(desired, statePath string) (applyBudget, error) {
	snapshot, err := desiredstate.Read(desired)
	if err != nil {
		return applyBudget{}, err
	}
	services, invalid := budgetServices(snapshot)
	var previous budgetPrevious
	if err := statefile.ReadDescriptor(statePath, &previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return applyBudget{}, fmt.Errorf("invalid previous activation budget: %w", err)
	}
	budget, err := calculateApplyBudget(services, previous)
	if invalid != nil || err != nil {
		// The compiler refuses these files with its own message. That has to
		// happen under the guard, which then restores the ones before them.
		budget, err = calculateApplyBudget(nil, previous)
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
	var budget applyBudget
	var err error
	switch {
	case *stdin && *desired == "" && *state == "":
		var packet struct {
			Document struct{ Services map[string]budgetService }
			Previous budgetPrevious
		}
		const maxInput = 64 << 20
		raw, readErr := io.ReadAll(io.LimitReader(input, maxInput+1))
		if readErr != nil || len(raw) > maxInput || json.Unmarshal(raw, &packet) != nil {
			err = errors.New("invalid apply budget input; services must be an object")
		} else {
			budget, err = calculateApplyBudget(packet.Document.Services, packet.Previous)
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
