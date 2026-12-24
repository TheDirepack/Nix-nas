package unitplan

import (
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func TestBudgetCountsImagesButBoundsTheGuard(t *testing.T) {
	services := map[string]BudgetService{}
	for _, id := range strings.Split("abcdefghijklmnopqrst", "") {
		service := BudgetService{}
		service.Runtime.Type = "oci"
		services[id] = service
	}
	budget, err := CalculateBudget(services, PreviousBudget{})
	if err != nil || budget.CommandSeconds < appmodel.ContainerStartSeconds || budget.TransactionSeconds != appmodel.GuardLimitSeconds {
		t.Fatalf("%+v %v", budget, err)
	}
	disabled := BudgetService{Enabled: new(bool)}
	disabled.Runtime.Type = "oci"
	budget, err = CalculateBudget(map[string]BudgetService{"off": disabled}, PreviousBudget{})
	if err != nil || budget.CommandSeconds != appmodel.MinimumActivationSeconds {
		t.Fatalf("a disabled application was charged: %+v %v", budget, err)
	}
}
