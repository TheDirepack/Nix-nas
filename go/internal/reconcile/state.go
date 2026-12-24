package reconcile

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/reconcilerule"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func unitStateWithin(ctx context.Context, systemctl nativetool.Systemctl, unit string, timeout time.Duration) string {
	state, _, code, err := systemctl.Run(ctx, timeout, "is-active", unit)
	if err != nil {
		return ""
	}
	return reconcilerule.Observed(code, state)
}

func unitState(ctx context.Context, systemctl nativetool.Systemctl, unit string) string {
	return unitStateWithin(ctx, systemctl, unit, unitplan.DefaultTimeout)
}

// interruptible reports whether a unit that is starting has no stable state to
// wait for: a job that runs, or a unit that fails and that systemd restarts. The
// apply that changes it restarts it.
func interruptible(ctx context.Context, systemctl nativetool.Systemctl, unit string) bool {
	output, _, code, err := systemctl.Run(ctx, unitplan.DefaultTimeout, "show", "--property=Type,ActiveState,SubState,NRestarts", unit)
	if err != nil || code != 0 {
		return false
	}
	properties := strings.Split(output, "\n")
	// Between two waits a restarted unit starts again. NRestarts alone stays set
	// after an old restart of a unit that runs now.
	return slices.Contains(properties, "SubState=auto-restart") ||
		slices.Contains(properties, "ActiveState=activating") &&
			(slices.Contains(properties, "Type=oneshot") || !slices.Contains(properties, "NRestarts=0"))
}
