package reconcile

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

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

type transactionPlan struct {
	next, previous                                        unitplan.State
	units, priorUnits                                     unitplan.Units
	systemd, quadlet                                      runtimeProjection
	staleSystemd, staleQuadlet                            map[string]string
	stop, changed, retired, changedSessions, runReadiness unitplan.Set
	timeout                                               time.Duration
	topologyChanged, noop                                 bool
	stateBytes                                            []byte
}

func planTransaction(args Args) (transactionPlan, error) {
	var plan transactionPlan
	var manifest unitplan.Manifest
	if _, err := statefile.Decode(args.Manifest, true, &manifest); err != nil {
		return plan, err
	}
	var err error
	plan.stateBytes, err = statefile.Decode(args.State, false, &plan.previous)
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
	roots, err := ownedProjectionRoots(args.Projection)
	if err != nil {
		return plan, err
	}
	plan.systemd = runtimeProjection{path: args.Systemd, generationRoots: roots}
	plan.quadlet = runtimeProjection{path: args.Quadlet, generationRoots: roots, quadlet: true}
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

func (plan *transactionPlan) classifyChanges(systemd, quadlet projectedLinks) {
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
