package reconcile

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/reconcilerule"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

const (
	// Recovery only observes and enqueues; it must not consume the guarded
	// apply's rollback budget waiting on a slow manager. Units left unprobed
	// are reported, not queued.
	recoveryCallTimeout = 15 * time.Second
	recoveryDeadline    = 90 * time.Second
)

type Recovery struct {
	Queued      []string `json:"queued"`
	Diagnostics []string `json:"diagnostics"`
}

// queueExpectedUnits queues starts for expected units that are cleanly inactive.
// Queueing is recovery only: it never waits, resets, rolls back or rejects the
// apply. Failed, transitional and unqueryable units keep their state and are
// reported as diagnostics. A gate is queued only with an owner observed
// stopped, even if the gate failed for the owner's previous instance; an owner
// observed running never has its gate rerun here.
func queueExpectedUnits(ctx context.Context, systemctl nativetool.Systemctl, start []string, readinessOwners map[string]string, exclude unitplan.Set, deadline time.Duration) Recovery {
	recovery := Recovery{Queued: []string{}, Diagnostics: []string{}}
	gates := map[string][]string{}
	for gate, owner := range readinessOwners {
		ownerGates := gates[owner]
		gates[owner] = append(ownerGates, gate)
	}
	for owner := range gates {
		slices.Sort(gates[owner])
	}
	isGate := unitplan.Set{}
	for gate := range readinessOwners {
		isGate[gate] = true
	}
	stop := time.Now().Add(deadline)
	for _, unit := range start {
		if isGate[unit] || exclude[unit] {
			continue
		}
		if !time.Now().Before(stop) {
			recovery.Diagnostics = append(recovery.Diagnostics, unit+": recovery time budget exhausted; not queued")
			continue
		}
		state := unitStateWithin(ctx, systemctl, unit, recoveryCallTimeout)
		switch reconcilerule.Recover(state) {
		case reconcilerule.RecoveryNone:
			continue
		case reconcilerule.RecoveryReport:
			recovery.Diagnostics = append(recovery.Diagnostics, unit+": "+cmp.Or(state, "state unavailable")+"; not queued")
			continue
		case reconcilerule.RecoveryQueue: // the unit starts below
		}
		unitGates := gates[unit]
		batch := append([]string{unit}, unitGates...)
		args := append([]string{"--no-block", "start"}, batch...)
		_, detail, code, err := systemctl.Run(ctx, recoveryCallTimeout, args...)
		if err != nil {
			recovery.Diagnostics = append(recovery.Diagnostics, unit+": "+err.Error())
			continue
		}
		if code != 0 {
			detail = strings.TrimSpace(detail)
			if len(detail) > 500 {
				detail = detail[:500]
			}
			recovery.Diagnostics = append(recovery.Diagnostics, unit+": start could not be queued: "+detail)
			continue
		}
		recovery.Queued = append(recovery.Queued, batch...)
	}
	return recovery
}
