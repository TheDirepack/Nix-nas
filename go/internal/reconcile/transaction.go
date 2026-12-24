package reconcile

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/reconcilerule"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

type Args struct {
	Manifest, State, Projection, Systemd, Quadlet, Systemctl string
}

type Result struct {
	Stopped  []string          `json:"stopped"`
	Changed  []string          `json:"changed"`
	Started  []string          `json:"started"`
	Failed   []string          `json:"failed,omitempty"`
	Skipped  map[string]string `json:"skipped,omitempty"`
	Noop     bool              `json:"noop"`
	Recovery Recovery          `json:"recovery"`
}

type transaction struct {
	transactionPlan
	systemctl                                nativetool.Systemctl
	initial, observed                        map[string]string
	liveSystemd, liveQuadlet                 map[string]string
	activated, disrupted, attemptedReadiness unitplan.Set
	activeUnlinked                           unitplan.Set
	stateCommitAttempted                     bool
	failed                                   []string
}

func (tx *transaction) snapshot(ctx context.Context) error {
	plan := tx.transactionPlan
	all := maps.Clone(plan.stop)
	all.Add(plan.changed.Intersect(plan.units.Owned), plan.units.Start.Without(plan.priorUnits.Start), plan.runReadiness)
	for gate := range plan.runReadiness {
		all[plan.next.ReadinessOwners[gate]] = true
	}
	var unstable []string
	for _, unit := range all.Sorted() {
		state := unitState(ctx, tx.systemctl, unit)
		if state == "activating" && interruptible(ctx, tx.systemctl, unit) {
			state = "failed"
		}
		tx.initial[unit] = state
		if !reconcilerule.Stable(state) {
			unstable = append(unstable, unit)
		}
	}
	if len(unstable) != 0 {
		return fmt.Errorf("unable to snapshot stable systemd state: %s", strings.Join(unstable, ", "))
	}
	maps.Copy(tx.observed, tx.initial)
	for _, unit := range plan.units.Owned.Sorted() {
		if _, checked := tx.observed[unit]; !checked {
			tx.observed[unit] = unitState(ctx, tx.systemctl, unit)
		}
	}
	for unit := range plan.changed {
		if appmodel.IsSessionTarget(unit) && plan.previous.Links[unit] == "" &&
			plan.next.Links[unit] != "" && reconcilerule.Running(tx.initial[unit]) {
			tx.activeUnlinked[unit], tx.changedSessions[unit], tx.stop[unit] = true, true, true
		}
	}
	var err error
	tx.liveSystemd, err = plan.systemd.snapshot(plan.next.Links, plan.staleSystemd)
	if err != nil {
		return err
	}
	tx.liveQuadlet, err = plan.quadlet.snapshot(plan.next.QuadletLinks, plan.staleQuadlet)
	if err != nil {
		return err
	}
	for _, unit := range slices.Sorted(maps.Keys(tx.initial)) {
		if unitState(ctx, tx.systemctl, unit) != tx.initial[unit] {
			if interruptible(ctx, tx.systemctl, unit) {
				tx.initial[unit], tx.observed[unit] = "failed", "failed"
				continue
			}
			return fmt.Errorf("systemd state changed before mutation: %s; retry after it settles", unit)
		}
	}
	return nil
}

func (tx *transaction) stopUnits(ctx context.Context) error {
	for _, unit := range tx.stop.Sorted() {
		if appmodel.IsSessionTarget(unit) {
			if tx.previous.Links[unit] == "" && tx.next.Links[unit] == "" {
				continue
			}
			if tx.priorUnits.Owned[unit] || tx.activeUnlinked[unit] {
				// Stopping a session target may terminate instances that rollback cannot recreate.
				tx.disrupted[unit] = true
			}
		}
		_, detail, status, err := tx.systemctl.Run(ctx, unitplan.DefaultTimeout, "stop", unit)
		if err != nil {
			return err
		}
		if status != 0 {
			detail = strings.ToLower(detail)
			if !strings.Contains(detail, "not found") && !strings.Contains(detail, "could not be found") &&
				!strings.Contains(detail, "not loaded") && !strings.Contains(detail, "masked") {
				return fmt.Errorf("systemctl stop %s failed: %s", unit, detail)
			}
		}
	}
	for _, unit := range tx.retired.Sorted() {
		if _, _, _, err := tx.systemctl.Run(ctx, unitplan.DefaultTimeout, "reset-failed", unit); err != nil {
			return err
		}
	}
	return nil
}

func (tx *transaction) detectDependencyStarts(ctx context.Context, includeReadiness bool) error {
	for _, owner := range tx.units.Owned.Without(tx.units.Readiness, tx.activated).Sorted() {
		initial := tx.observed[owner]
		if initial != "inactive" && initial != "failed" && initial != "unknown" {
			continue
		}
		now := unitState(ctx, tx.systemctl, owner)
		if now == "" {
			tx.initial[owner] = initial
			return fmt.Errorf("unable to inspect dependency activation: %s", owner)
		}
		if !reconcilerule.Running(now) && now != "activating" {
			continue
		}
		tx.activated[owner], tx.initial[owner] = true, initial
		if !includeReadiness {
			continue
		}
		for gate, gateOwner := range tx.next.ReadinessOwners {
			if gateOwner != owner {
				continue
			}
			prior := tx.observed[gate]
			if !reconcilerule.Stable(prior) {
				return fmt.Errorf("unable to snapshot dependency readiness: %s", gate)
			}
			tx.initial[gate], tx.runReadiness[gate] = prior, true
		}
	}
	return nil
}

// activate starts units. The first apply after a boot has nothing to return to:
// a rollback would leave every application stopped because one cannot start. It
// records the failure and continues instead.
func (tx *transaction) activate(ctx context.Context, verb string, units ...string) error {
	err := tx.systemctl.Checked(ctx, tx.timeout, append([]string{verb}, units...)...)
	if reconcilerule.RollsBack(err != nil, tx.stateBytes != nil, ctx.Err() != nil) {
		return err
	}
	if err != nil {
		tx.failed = append(tx.failed, err.Error())
	}
	return nil
}

func (tx *transaction) applyChanges(ctx context.Context, statePath string, commit func(string, []byte) error) (Result, error) {
	var result Result
	if err := tx.stopUnits(ctx); err != nil {
		return result, err
	}
	for _, entry := range []struct {
		runtime runtimeProjection
		links   map[string]string
	}{{tx.systemd, tx.next.Links}, {tx.quadlet, tx.next.QuadletLinks}, {tx.systemd, tx.staleSystemd}, {tx.quadlet, tx.staleQuadlet}} {
		if err := entry.runtime.updateLinks(entry.links); err != nil {
			return result, err
		}
	}
	if tx.topologyChanged {
		if err := tx.systemctl.Checked(ctx, unitplan.DefaultTimeout, "daemon-reload"); err != nil {
			return result, err
		}
	}

	restarted := unitplan.Set{}
	for _, unit := range tx.changed.Intersect(tx.units.Owned).Without(tx.units.Readiness, tx.changedSessions).Sorted() {
		tx.activated[unit] = true
		verb := "try-restart"
		if tx.units.Start[unit] {
			verb, restarted[unit] = "restart", true
		}
		if err := tx.activate(ctx, verb, unit); err != nil {
			return result, err
		}
	}
	start := tx.units.Start.Without(tx.priorUnits.Start, restarted, tx.units.Readiness)
	for _, unit := range start.Sorted() {
		tx.activated[unit] = true
		if err := tx.activate(ctx, "start", unit); err != nil {
			return result, err
		}
	}
	if err := tx.detectDependencyStarts(ctx, true); err != nil {
		return result, err
	}
	if len(tx.runReadiness) != 0 {
		tx.attemptedReadiness.Add(tx.runReadiness)
		if err := tx.activate(ctx, "restart", tx.runReadiness.Sorted()...); err != nil {
			return result, err
		}
		restarted.Add(tx.runReadiness)
	}
	raw, err := json.MarshalIndent(tx.next, "", "  ")
	if err != nil {
		return result, err
	}
	tx.stateCommitAttempted = true
	err = commit(statePath, append(raw, '\n'))
	if err != nil {
		return result, err
	}
	start.Add(restarted)
	// The apply committed. Expected units that are merely stopped (for example
	// by a protected-target stop or a locked-boot condition skip) are queued
	// outside the transaction; their outcome is reported by V2 status, never
	// by this apply's success or rollback.
	exclude := maps.Clone(tx.stop)
	exclude.Add(start, restarted, tx.activated)
	recovery := queueExpectedUnits(ctx, tx.systemctl, tx.units.Start.Sorted(), tx.next.ReadinessOwners, exclude, recoveryDeadline)
	return Result{Stopped: tx.stop.Sorted(), Changed: tx.changed.Sorted(), Started: start.Sorted(), Failed: tx.failed, Skipped: tx.next.Skipped, Recovery: recovery}, nil
}

func Run(ctx context.Context, args Args, commit func(string, []byte) error) (Result, error) {
	plan, err := planTransaction(args)
	if err != nil {
		return Result{}, err
	}
	if plan.noop {
		systemctl := nativetool.Systemctl(args.Systemctl)
		recovery := queueExpectedUnits(ctx, systemctl, plan.units.Start.Sorted(), plan.next.ReadinessOwners, unitplan.Set{}, recoveryDeadline)
		return Result{Stopped: []string{}, Changed: []string{}, Started: []string{}, Noop: true, Skipped: plan.next.Skipped, Recovery: recovery}, nil
	}
	tx := transaction{transactionPlan: plan, systemctl: nativetool.Systemctl(args.Systemctl),
		initial: map[string]string{}, observed: map[string]string{}, activated: unitplan.Set{},
		disrupted: unitplan.Set{}, attemptedReadiness: unitplan.Set{}, activeUnlinked: unitplan.Set{}}
	if err := tx.snapshot(ctx); err != nil {
		return Result{}, err
	}
	result, err := tx.applyChanges(ctx, args.State, commit)
	if err != nil {
		return result, tx.rollback(ctx, args, err)
	}
	return result, nil
}
