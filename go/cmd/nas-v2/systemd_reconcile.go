package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

const (
	// Recovery only observes and enqueues; it must not consume the guarded
	// apply's rollback budget waiting on a slow manager. Units left unprobed
	// are reported, not queued.
	recoveryCallTimeout = 15 * time.Second
	recoveryDeadline    = 90 * time.Second
)

type reconcileArgs struct {
	manifest, state, projection, systemd, quadlet, systemctl string
}

type reconcileRecovery struct {
	Queued      []string `json:"queued"`
	Diagnostics []string `json:"diagnostics"`
}

type reconcileResult struct {
	Stopped  []string          `json:"stopped"`
	Changed  []string          `json:"changed"`
	Started  []string          `json:"started"`
	Failed   []string          `json:"failed,omitempty"`
	Skipped  map[string]string `json:"skipped,omitempty"`
	Noop     bool              `json:"noop"`
	Recovery reconcileRecovery `json:"recovery"`
}

func validateReadiness(plan unitplan.Manifest, units unitplan.Units, links projectedLinks) error {
	if len(units.Start.Without(units.Owned)) != 0 || len(units.Stop.Without(units.Owned)) != 0 {
		return errors.New("startUnits and stopUnits must be owned units")
	}
	if len(units.Readiness.Without(units.Start)) != 0 {
		return errors.New("readinessUnits must be started owned units")
	}
	if len(plan.ReadinessOwners) != len(units.Readiness) {
		return errors.New("readinessOwners must map each gate to a started owner")
	}
	for _, gate := range units.Readiness.Sorted() {
		owner := plan.ReadinessOwners[gate]
		if !units.Start[owner] || units.Readiness[owner] {
			return errors.New("readinessOwners must map each gate to a started owner")
		}
		path := links.sources[gate]
		if path == "" {
			return fmt.Errorf("readinessOwners gate has no generated unit: %s", gate)
		}
		if err := validateGateDependencies(path, owner); err != nil {
			return fmt.Errorf("readinessOwners must match the declared gate owner: %s: %w", gate, err)
		}
	}
	return nil
}

func validateGateDependencies(path, owner string) error {
	raw, err := statefile.Read(path, true)
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	section := ""
	dependencies := map[string]string{}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			continue
		}
		if section != "Unit" {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if found && (key == "Requires" || key == "After") {
			if _, duplicate := dependencies[key]; duplicate {
				return fmt.Errorf("readiness gate repeats %s", key)
			}
			dependencies[key] = strings.TrimSpace(value)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if dependencies["Requires"] != owner || dependencies["After"] != owner {
		return errors.New("readiness gate requires and follows a different unit")
	}
	return nil
}

type reconcilePlan struct {
	next, previous                                        unitplan.State
	units, priorUnits                                     unitplan.Units
	systemd, quadlet                                      runtimeProjection
	staleSystemd, staleQuadlet                            map[string]string
	stop, changed, retired, changedSessions, runReadiness unitplan.Set
	timeout                                               time.Duration
	topologyChanged, noop                                 bool
	stateBytes                                            []byte
}

func planSystemdReconcile(args reconcileArgs) (reconcilePlan, error) {
	var plan reconcilePlan
	var manifest unitplan.Manifest
	if _, err := statefile.Decode(args.manifest, true, &manifest); err != nil {
		return plan, err
	}
	var err error
	plan.stateBytes, err = statefile.Decode(args.state, false, &plan.previous)
	if err != nil {
		return plan, fmt.Errorf("previous reconcile state: %w", err)
	}
	if manifest.SchemaVersion != 1 {
		return plan, errors.New("unsupported systemd projection manifest version")
	}
	plan.timeout, err = manifest.Timeout()
	if err != nil {
		return plan, err
	}
	priorTimeout, err := plan.previous.Timeout()
	if err != nil {
		return plan, fmt.Errorf("previous reconcile state: %w", err)
	}
	if priorTimeout > plan.timeout {
		plan.timeout = priorTimeout
	}
	plan.units, err = manifest.Sets()
	if err != nil {
		return plan, err
	}
	plan.priorUnits, err = plan.previous.Sets()
	if err != nil {
		return plan, fmt.Errorf("previous reconcile state: %w", err)
	}
	roots, err := ownedProjectionRoots(args.projection)
	if err != nil {
		return plan, err
	}
	plan.systemd = runtimeProjection{path: args.systemd, generationRoots: roots}
	plan.quadlet = runtimeProjection{path: args.quadlet, generationRoots: roots, quadlet: true}
	systemd, err := plan.systemd.parseLinks(manifest.Links)
	if err != nil {
		return plan, err
	}
	quadlet, err := plan.quadlet.parseLinks(manifest.QuadletLinks)
	if err != nil {
		return plan, err
	}
	if err := validateReadiness(manifest, plan.units, systemd); err != nil {
		return plan, err
	}
	plan.staleSystemd, err = plan.systemd.staleLinks(plan.previous.Links, systemd.sources)
	if err != nil {
		return plan, err
	}
	plan.staleQuadlet, err = plan.quadlet.staleLinks(plan.previous.QuadletLinks, quadlet.sources)
	if err != nil {
		return plan, err
	}
	plan.next = unitplan.State{Lifecycle: manifest.Lifecycle,
		Links: systemd.sources, LinkHashes: systemd.hashes, QuadletLinks: quadlet.sources, QuadletHashes: quadlet.hashes}
	if plan.next.ActivationTimeoutSeconds == nil {
		seconds := int(unitplan.DefaultTimeout / time.Second)
		plan.next.ActivationTimeoutSeconds = &seconds
	}
	plan.next.OwnedUnits, plan.next.StartUnits = plan.units.Owned.Sorted(), plan.units.Start.Sorted()
	plan.next.StopUnits, plan.next.ReadinessUnits = plan.units.Stop.Sorted(), plan.units.Readiness.Sorted()
	if plan.next.ReadinessOwners == nil {
		plan.next.ReadinessOwners = map[string]string{}
	}
	if plan.next.Fingerprints == nil {
		plan.next.Fingerprints = map[string]string{}
	}
	plan.classifyChanges(systemd, quadlet)
	return plan, nil
}

func (plan *reconcilePlan) classifyChanges(systemd, quadlet projectedLinks) {
	previous, next := plan.previous, plan.next
	contentChanged := !maps.Equal(next.LinkHashes, previous.LinkHashes) || !maps.Equal(next.QuadletHashes, previous.QuadletHashes) ||
		len(plan.staleSystemd) != 0 || len(plan.staleQuadlet) != 0 || systemd.drift || quadlet.drift
	plan.topologyChanged = contentChanged || systemd.moved || quadlet.moved
	units, prior := plan.units, plan.priorUnits
	lifecycleChanged := !maps.Equal(units.Owned, prior.Owned) || !maps.Equal(units.Start, prior.Start) ||
		!maps.Equal(units.Stop, prior.Stop) || !maps.Equal(units.Readiness, prior.Readiness) ||
		!maps.Equal(next.ReadinessOwners, previous.ReadinessOwners) || !maps.Equal(next.Skipped, previous.Skipped)
	plan.noop = plan.stateBytes != nil && !contentChanged && !lifecycleChanged && maps.Equal(next.Fingerprints, previous.Fingerprints)

	plan.retired = prior.Owned.Without(units.Owned)
	plan.stop = maps.Clone(plan.retired)
	plan.stop.Add(prior.Start.Without(units.Start), units.Stop)
	plan.changed, plan.changedSessions = unitplan.Set{}, unitplan.Set{}
	for target, digest := range next.LinkHashes {
		if previous.LinkHashes[target] != digest {
			plan.changed[systemd.affected[target]] = true
		}
	}
	for target, digest := range next.QuadletHashes {
		if previous.QuadletHashes[target] != digest {
			plan.changed[quadlet.affected[target]] = true
		}
	}
	for unit, digest := range next.Fingerprints {
		if priorDigest, present := previous.Fingerprints[unit]; !present || digest != priorDigest {
			plan.changed[unit] = true
		}
	}
	for unit := range plan.changed {
		if appmodel.IsSessionTarget(unit) && previous.Links[unit] != "" {
			plan.changedSessions[unit], plan.stop[unit] = true, true
		}
	}

	activations := plan.changed.Intersect(units.Owned).Without(units.Readiness, plan.changedSessions)
	activations.Add(units.Start.Without(prior.Start, units.Readiness))
	plan.runReadiness = unitplan.Set{}
	for gate, owner := range next.ReadinessOwners {
		if !prior.Readiness[gate] || next.Fingerprints[gate] != previous.Fingerprints[gate] ||
			owner != previous.ReadinessOwners[gate] || activations[owner] {
			plan.runReadiness[gate] = true
		}
	}
}

func unitStateWithin(ctx context.Context, systemctl nativetool.Systemctl, unit string, timeout time.Duration) string {
	state, _, code, err := systemctl.Run(ctx, timeout, "is-active", unit)
	if err != nil {
		return ""
	}
	switch code {
	case 0:
		if state == "active" || state == "reloading" || state == "refreshing" {
			return state
		}
	case 3:
		if state == "inactive" || state == "failed" || state == "activating" || state == "deactivating" || state == "maintenance" {
			return state
		}
	case 4:
		if state == "unknown" || state == "inactive" {
			return state
		}
	}
	return ""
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

// queueExpectedUnits queues starts for expected units that are cleanly inactive.
// Queueing is recovery only: it never waits, resets, rolls back or rejects the
// apply. Failed, transitional and unqueryable units keep their state and are
// reported as diagnostics. A gate is queued only with an owner observed
// stopped, even if the gate failed for the owner's previous instance; an owner
// observed running never has its gate rerun here.
func queueExpectedUnits(ctx context.Context, systemctl nativetool.Systemctl, start []string, readinessOwners map[string]string, exclude unitplan.Set, deadline time.Duration) reconcileRecovery {
	recovery := reconcileRecovery{Queued: []string{}, Diagnostics: []string{}}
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
		if state == "" {
			recovery.Diagnostics = append(recovery.Diagnostics, unit+": state unavailable; not queued")
			continue
		}
		if state != "inactive" {
			if state != "active" && state != "reloading" && state != "refreshing" {
				recovery.Diagnostics = append(recovery.Diagnostics, unit+": "+state+"; not queued")
			}
			continue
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

func stableUnitState(state string) bool {
	switch state {
	case "", "activating", "deactivating", "reloading", "refreshing":
		return false
	default:
		return true
	}
}

func activeUnitState(state string) bool {
	return state == "active" || state == "reloading" || state == "refreshing"
}

type systemdTransaction struct {
	reconcilePlan
	systemctl                                nativetool.Systemctl
	initial, observed                        map[string]string
	liveSystemd, liveQuadlet                 map[string]string
	activated, disrupted, attemptedReadiness unitplan.Set
	activeUnlinked                           unitplan.Set
	stateCommitAttempted                     bool
	failed                                   []string
}

func (tx *systemdTransaction) snapshot(ctx context.Context) error {
	plan := tx.reconcilePlan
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
		if !stableUnitState(state) {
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
			plan.next.Links[unit] != "" && activeUnitState(tx.initial[unit]) {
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

func (tx *systemdTransaction) stopUnits(ctx context.Context) error {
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

func (tx *systemdTransaction) detectDependencyStarts(ctx context.Context, includeReadiness bool) error {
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
		if !activeUnitState(now) && now != "activating" {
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
			if !stableUnitState(prior) {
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
func (tx *systemdTransaction) activate(ctx context.Context, verb string, units ...string) error {
	err := tx.systemctl.Checked(ctx, tx.timeout, append([]string{verb}, units...)...)
	if err == nil || tx.stateBytes != nil || ctx.Err() != nil {
		return err
	}
	tx.failed = append(tx.failed, err.Error())
	return nil
}

func (tx *systemdTransaction) applyChanges(ctx context.Context, statePath string, commit func(string, []byte) error) (reconcileResult, error) {
	var result reconcileResult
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
	return reconcileResult{Stopped: tx.stop.Sorted(), Changed: tx.changed.Sorted(), Started: start.Sorted(), Failed: tx.failed, Skipped: tx.next.Skipped, Recovery: recovery}, nil
}

func restoreReconcileState(path string, initial []byte) error {
	current, err := statefile.Read(path, false)
	if err != nil || bytes.Equal(current, initial) {
		return err
	}
	if initial == nil {
		return statefile.Remove(path)
	}
	return statefile.WritePrivate(path, initial)
}

func (tx *systemdTransaction) restoreLinks(ctx context.Context) error {
	err := errors.Join(tx.systemd.updateLinks(tx.liveSystemd), tx.quadlet.updateLinks(tx.liveQuadlet))
	if err == nil && tx.topologyChanged {
		err = tx.systemctl.Checked(ctx, unitplan.DefaultTimeout, "daemon-reload")
	}
	return err
}

func recordRollbackFailure(failures *[]error, err error) {
	if err != nil {
		*failures = append(*failures, err)
	}
}

func (tx *systemdTransaction) rollback(ctx context.Context, args reconcileArgs, original error) error {
	// A signaled reconcile still restores its snapshot before it exits.
	ctx = context.WithoutCancel(ctx)
	var failures []error
	if len(tx.activated) != 0 {
		recordRollbackFailure(&failures, tx.detectDependencyStarts(ctx, false))
	}
	linksErr := tx.restoreLinks(ctx)
	recordRollbackFailure(&failures, linksErr)
	if linksErr == nil {
		for _, unit := range tx.activated.Without(tx.disrupted).Sorted() {
			if activeUnitState(tx.initial[unit]) {
				recordRollbackFailure(&failures, tx.systemctl.Checked(ctx, tx.timeout, "restart", unit))
			}
		}
	}
	for _, unit := range slices.Sorted(maps.Keys(tx.initial)) {
		if tx.disrupted[unit] {
			continue
		}
		wasActive := activeUnitState(tx.initial[unit])
		now := unitState(ctx, tx.systemctl, unit)
		activating := !wasActive && tx.activated[unit] && now == "activating"
		if !stableUnitState(now) && !activating {
			recordRollbackFailure(&failures, fmt.Errorf("unable to verify rollback active state for %s", unit))
			continue
		}
		if wasActive == (activeUnitState(now) || activating) {
			continue
		}
		if wasActive && linksErr != nil {
			recordRollbackFailure(&failures, fmt.Errorf("cannot safely start %s without restored links", unit))
			continue
		}
		verb := "stop"
		if wasActive {
			verb = "start"
		}
		recordRollbackFailure(&failures, tx.systemctl.Checked(ctx, tx.timeout, verb, unit))
	}
	var priorFailures []string
	for _, gate := range tx.attemptedReadiness.Sorted() {
		if tx.initial[gate] == "failed" {
			priorFailures = append(priorFailures, gate)
			continue
		}
		if len(failures) != 0 || activeUnitState(tx.initial[gate]) {
			continue
		}
		switch state := unitState(ctx, tx.systemctl, gate); state {
		case "":
			recordRollbackFailure(&failures, fmt.Errorf("unable to verify readiness rollback state for %s", gate))
		case "failed":
			recordRollbackFailure(&failures, tx.systemctl.Checked(ctx, unitplan.DefaultTimeout, "reset-failed", gate))
		}
	}
	if tx.stateCommitAttempted {
		if err := restoreReconcileState(args.state, tx.stateBytes); err != nil {
			recordRollbackFailure(&failures, fmt.Errorf("unable to restore reconcile state: %w", err))
		}
	}

	detail := original.Error()
	if len(priorFailures) != 0 {
		detail += "; readiness units already failed before apply: " + strings.Join(priorFailures, ", ")
	}
	if len(failures) != 0 {
		messages := make([]string, 0, len(failures))
		for _, err := range failures {
			messages = append(messages, err.Error())
		}
		detail += "; rollback failed: " + strings.Join(messages, "; ")
	}
	if len(tx.disrupted) != 0 {
		detail += "; transient instances may have been terminated under " + strings.Join(tx.disrupted.Sorted(), ", ") +
			" and cannot be recreated by target restart"
	}
	if len(failures) != 0 || len(tx.disrupted) != 0 {
		detail = "systemd reconcile failed: " + detail + "; manual recovery required"
	}
	return errors.New(detail)
}

func reconcileSystemd(ctx context.Context, args reconcileArgs, commit func(string, []byte) error) (reconcileResult, error) {
	plan, err := planSystemdReconcile(args)
	if err != nil {
		return reconcileResult{}, err
	}
	if plan.noop {
		systemctl := nativetool.Systemctl(args.systemctl)
		recovery := queueExpectedUnits(ctx, systemctl, plan.units.Start.Sorted(), plan.next.ReadinessOwners, unitplan.Set{}, recoveryDeadline)
		return reconcileResult{Stopped: []string{}, Changed: []string{}, Started: []string{}, Noop: true, Skipped: plan.next.Skipped, Recovery: recovery}, nil
	}
	tx := systemdTransaction{reconcilePlan: plan, systemctl: nativetool.Systemctl(args.systemctl),
		initial: map[string]string{}, observed: map[string]string{}, activated: unitplan.Set{},
		disrupted: unitplan.Set{}, attemptedReadiness: unitplan.Set{}, activeUnlinked: unitplan.Set{}}
	if err := tx.snapshot(ctx); err != nil {
		return reconcileResult{}, err
	}
	result, err := tx.applyChanges(ctx, args.state, commit)
	if err != nil {
		return result, tx.rollback(ctx, args, err)
	}
	return result, nil
}

func runSystemdReconcile(ctx context.Context, argv []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("systemd-reconcile", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var args reconcileArgs
	flags.StringVar(&args.manifest, "manifest", "", "generated systemd manifest")
	flags.StringVar(&args.state, "state", "/run/nas-control/systemd-reconciled.json", "reconciled state file")
	flags.StringVar(&args.projection, "projection-root", "", "selected systemd generation")
	flags.StringVar(&args.systemd, "systemd-runtime-dir", "/run/systemd/system", "systemd runtime directory")
	flags.StringVar(&args.quadlet, "quadlet-runtime-dir", "/run/containers/systemd", "Quadlet runtime directory")
	flags.StringVar(&args.systemctl, "systemctl", "", "pinned systemctl executable")
	if err := flags.Parse(argv); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, path := range []*string{&args.manifest, &args.state, &args.projection, &args.systemd, &args.quadlet, &args.systemctl} {
		safe, err := syspath.NewAbs(*path)
		if err != nil {
			fmt.Fprintf(stderr, "systemd reconcile requires absolute safe paths: %v\n", err)
			return 2
		}
		*path = safe.String()
	}
	result, err := reconcileSystemd(ctx, args, statefile.WritePrivate)
	for _, id := range slices.Sorted(maps.Keys(result.Skipped)) {
		fmt.Fprintf(stderr, "nas-v2-systemd-reconcile: application %q was left out: %s\n", id, result.Skipped[id])
	}
	for _, failure := range result.Failed {
		fmt.Fprintf(stderr, "nas-v2-systemd-reconcile: not started after the boot: %s\n", failure)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2-systemd-reconcile: %v\n", err)
		return 2
	}
	return 0
}
