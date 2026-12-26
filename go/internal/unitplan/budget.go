package unitplan

import (
	"encoding/json"
	"errors"
	"maps"
	"math"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

type BudgetService struct {
	Enabled      *bool
	Runtime      struct{ Type string }
	Dependencies []struct{ Service, Condition string }
	Readiness    *struct{ TimeoutSeconds *int64 }
	Workload     struct{ Schedules []json.RawMessage }
}

func (service BudgetService) probeSeconds() int64 {
	if service.Readiness == nil || service.Readiness.TimeoutSeconds == nil {
		return 70
	}
	return *service.Readiness.TimeoutSeconds + 10
}

type PreviousBudget struct {
	OwnedUnits               []json.RawMessage
	ActivationTimeoutSeconds *int64
}

type Budget struct {
	CommandSeconds     int64  `json:"commandSeconds"`
	TransactionSeconds int64  `json:"transactionSeconds"`
	DesiredSHA256      string `json:"desiredSha256,omitempty"`
}

func dependencyCost(services map[string]BudgetService, root string) int64 {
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

func CalculateBudget(services map[string]BudgetService, previous PreviousBudget) (Budget, error) {
	const maxSeconds = math.MaxInt64/int64(time.Second) - 30
	previousCommand := int64(appmodel.MinimumActivationSeconds)
	if previous.ActivationTimeoutSeconds != nil {
		previousCommand = *previous.ActivationTimeoutSeconds
	}
	priorUnits := int64(len(previous.OwnedUnits))
	if previousCommand < appmodel.MinimumActivationSeconds || previousCommand > maxSeconds ||
		priorUnits > maxSeconds/(previousCommand+appmodel.MinimumActivationSeconds) {
		return Budget{}, errors.New("invalid previous activation budget")
	}
	var total, probes, schedules int64
	command := int64(appmodel.MinimumActivationSeconds)
	services = maps.Clone(services)
	maps.DeleteFunc(services, func(_ string, service BudgetService) bool { return !appmodel.Enabled(service.Enabled) })
	for _, service := range services {
		if service.Readiness != nil {
			seconds := service.probeSeconds()
			if seconds < 11 || seconds > 3610 {
				return Budget{}, errors.New("invalid service readiness timeout for apply budgeting")
			}
			probes += seconds
		}
		schedules += int64(len(service.Workload.Schedules))
	}
	for name := range services {
		cost := dependencyCost(services, name)
		total += cost
		if total > maxSeconds/2 {
			return Budget{}, errors.New("desired apply budget exceeds the supported duration")
		}
		if cost > command {
			command = cost
		}
	}
	// The first part holds the fixed steps and three minutes for new sign-ins.
	transaction := int64(480) + 2*total + appmodel.MinimumActivationSeconds*(priorUnits+2*schedules) +
		command + 2*probes + priorUnits*previousCommand
	command = max(command+probes, previousCommand)
	transaction = min(transaction, max(appmodel.GuardLimitSeconds, 780+2*command))
	if transaction > maxSeconds {
		return Budget{}, errors.New("desired apply budget exceeds the supported duration")
	}
	return Budget{CommandSeconds: command, TransactionSeconds: transaction}, nil
}
