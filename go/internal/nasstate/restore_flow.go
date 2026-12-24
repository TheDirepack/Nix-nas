package nasstate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/staterule"
)

// restoreDrift reports whether any authority differs from the bundle. A
// restore of identical state would otherwise capture a rollback, quiesce
// services for no change.
func (m *Manager) restoreDrift(staging *Staging, manifest *Manifest) (bool, error) {
	registry, err := m.registryByName()
	if err != nil {
		return false, err
	}
	for _, entry := range manifest.Entries {
		authority, err := registry.lookup(entry.Name)
		if err != nil {
			return false, err
		}
		switch {
		case entry.Status == StatusCaptured:
			exists, err := pathExists(authority.Source())
			if err != nil || !exists {
				return true, err
			}
			payload, err := payloadPath(staging, entry)
			if err != nil {
				return false, err
			}
			// Restore keeps the destination's local ownership and mode policy,
			// so only content counts as drift.
			matches, err := m.fn.contentMatches(authority.Source(), payload)
			if err != nil || !matches {
				return true, err
			}
		case entry.Status == StatusAbsent && authority.Kind() == KindPath:
			exists, err := pathExists(authority.Source())
			if err != nil || exists {
				return true, err
			}
		}
	}
	return false, nil
}

// RestoreResult reports a finished restore.
type RestoreResult struct {
	OK             bool      `json:"ok"`
	RestoreID      RestoreID `json:"restoreId"`
	Skipped        bool      `json:"skipped,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	RollbackBundle string    `json:"rollbackBundle,omitempty"`
	Restored       string    `json:"restored,omitempty"`
	// Outcome says what is in effect; Warnings names what was left undone after
	// the restore itself was complete.
	Outcome  outcome.Result `json:"outcome"`
	Warnings []string       `json:"warnings,omitempty"`
}

// restoreBundle applies a verified bundle with rollback protection.
func (m *Manager) restoreBundle(bundle string, options RestoreOptions) (RestoreResult, error) {
	if err := m.requireRoot(); err != nil {
		return RestoreResult{}, err
	}
	if err := m.requireResolvedRestore(); err != nil {
		return RestoreResult{}, err
	}
	if err := m.secureRollbackRoot(); err != nil {
		return RestoreResult{}, err
	}
	expanded, err := m.expandedBundleSize(bundle)
	if err != nil {
		return RestoreResult{}, err
	}
	tempRoot, err := m.runtimeRoot()
	if err != nil {
		return RestoreResult{}, err
	}
	if err := requireFreeSpace(tempRoot, max(expanded*2, 64*1024*1024)); err != nil {
		return RestoreResult{}, err
	}
	info, err := os.Stat(bundle)
	if err != nil {
		return RestoreResult{}, err
	}
	if err := requireFreeSpace(m.cfg.RollbackRoot, staterule.RestoreSpace(expanded, info.Size(), 128*1024*1024)); err != nil {
		return RestoreResult{}, err
	}
	restoreID, err := NewRestoreID(randomHex(12))
	if err != nil {
		return RestoreResult{}, err
	}
	started := m.now().Unix()
	if err := m.journal("preparing", func(r *journalRecord) {
		r.RestoreID, r.Bundle, r.StartedAt, r.ExpandedBytes, r.Errors = &restoreID, &bundle, &started, &expanded, []string{}
	}); err != nil {
		return RestoreResult{}, err
	}
	directory, cleanup, err := m.stateTempDir("nas-state-restore.")
	if err != nil {
		return RestoreResult{}, m.failEarly(err)
	}
	defer cleanup()

	var (
		staging       *Staging
		manifest      *Manifest
		applyManifest *Manifest
		networkChange bool
		rollback      string
		snapshot      UnitSnapshot
	)
	prepare := func() error {
		var err error
		if staging, err = m.stageBundle(bundle, directory); err != nil {
			return err
		}
		manifest = staging.manifest
		host, err := m.hostname()
		if err != nil {
			return err
		}
		if options.ConfirmHost != host || manifest.HostName != host {
			return stateErrorf("Restore confirmation and bundle hostname must match this host")
		}
		if !manifest.Complete && !options.AllowPartial {
			return stateErrorf("Partial bundles require --allow-partial")
		}
		for _, entry := range manifest.Entries {
			if entry.Sensitive && entry.Status == StatusCaptured && !options.IncludeSensitive {
				return stateErrorf("Sensitive bundle restore requires --include-sensitive")
			}
		}
		if networkChange, err = m.fn.networkAck(staging, manifest, options.AllowNetworkDisconnect); err != nil {
			return err
		}
		applyManifest = restoreManifestForNetworkPolicy(manifest, networkChange)
		if err := m.pruneRollbacks(bundle); err != nil {
			return err
		}
		rollback = filepath.Join(m.cfg.RollbackRoot, "rollback-"+strconv.FormatInt(m.now().Unix(), 10)+"-"+randomHex(4)+".tar.gz")
		units, err := m.restoreUnits()
		if err != nil {
			return err
		}
		selected := units[:0:0]
		for _, unit := range units {
			if networkChange || (unit != "NetworkManager.service" && unit != "firewalld.service") {
				selected = append(selected, unit)
			}
		}
		snapshot, err = m.fn.captureUnits(selected)
		return err
	}
	if err := prepare(); err != nil {
		return RestoreResult{}, m.failEarly(err)
	}

	// The pre-check is advisory: any failure means drift cannot be ruled out.
	if drift, err := m.restoreDrift(staging, applyManifest); err == nil && !drift {
		completed := m.now().Unix()
		if err := m.journal("skipped-unchanged", func(r *journalRecord) { r.CompletedAt = &completed }); err == nil {
			return RestoreResult{OK: true, RestoreID: restoreID, Skipped: true, Reason: "no drift",
				Outcome: outcome.Result{Rollback: outcome.None, CleanupComplete: true}}, nil
		}
	}

	stateMutated := false
	final := outcome.Result{Committed: true, Rollback: outcome.None, CleanupComplete: true}
	var warnings []string
	original := func() error {
		if err := m.journal("capturing-rollback", func(r *journalRecord) {
			r.RollbackBundle, r.UnitSnapshot = &rollback, snapshot.AsMap()
		}); err != nil {
			return err
		}
		capture := false
		if _, err := m.fn.exportBundle(rollback, true, &capture); err != nil {
			return err
		}
		if err := m.journal("rollback-captured", func(r *journalRecord) { r.RollbackBundle = &rollback }); err != nil {
			return err
		}
		// Reject absence conflicts while the runtime is untouched: stopping a
		// unit with CleanupOnExit=yes already changes the live system.
		if err := m.preflightRestoreAbsence(applyManifest, options.RestoreAbsence); err != nil {
			return err
		}
		if err := m.journal("quiescing", nil); err != nil {
			return err
		}
		if err := m.fn.stopUnits(snapshot); err != nil {
			return err
		}
		if err := m.journal("quiesced", func(r *journalRecord) { r.UnitSnapshot = snapshot.AsMap() }); err != nil {
			return err
		}
		stateMutated = true
		if err := m.fn.applyExtracted(staging, applyManifest, options.RestoreAbsence); outcome.IsCommitted(err) {
			final.CleanupComplete, warnings = false, append(warnings, err.Error())
		} else if err != nil {
			return err
		}
		if err := m.journal("state-applied", func(r *journalRecord) { r.Errors = warnings }); err != nil {
			return err
		}
		// Verification runs before runtime consumers restart: a writer that
		// touches a restored file first would make the commit look drifted.
		if err := m.fn.verifyRestored(staging, applyManifest); err != nil {
			return err
		}
		if err := m.fn.reapplyConsumers(snapshot); err != nil {
			return err
		}
		completed := m.now().Unix()
		return m.journal("committed", func(r *journalRecord) { r.CompletedAt, r.Outcome = &completed, &final })
	}()
	if original != nil {
		return RestoreResult{}, m.compensate(original, stateMutated, rollback, snapshot, networkChange)
	}
	if err := m.pruneRollbacks(bundle); err != nil {
		final.CleanupComplete, warnings = false, append(warnings, "old rollback bundles were not removed: "+err.Error())
	}
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "warning: the state is restored, but the clean-up is incomplete: %s\n", warning)
	}
	return RestoreResult{OK: true, RestoreID: restoreID, RollbackBundle: rollback, Restored: bundle, Outcome: final, Warnings: warnings}, nil
}

func (m *Manager) failEarly(cause error) error {
	text, completed := cause.Error(), m.now().Unix()
	if err := m.journal("failed", func(r *journalRecord) { r.PrimaryError, r.CompletedAt = &text, &completed }); err != nil {
		return err
	}
	return cause
}

// compensate undoes a failed restore: before any state was applied only the
// units are recovered, afterwards the captured rollback bundle is re-applied.
func (m *Manager) compensate(original error, stateMutated bool, rollback string, snapshot UnitSnapshot, networkChange bool) error {
	primary := original.Error()
	if !stateMutated {
		if unitErr := m.fn.restoreUnits(snapshot); unitErr != nil {
			detail, completed := "rollback capture failed before state apply; unit recovery failed: "+unitErr.Error(), m.now().Unix()
			if err := m.journal("manual-recovery-required", func(r *journalRecord) {
				r.PrimaryError, r.RollbackError, r.CompletedAt = &primary, &detail, &completed
				r.Outcome = &outcome.Result{Rollback: outcome.None, RecoveryRequired: true}
			}); err != nil {
				return err
			}
			return causedErrorf(original, "Restore preparation failed: %s; service recovery also failed: %s", original, unitErr)
		}
		completed := m.now().Unix()
		if err := m.journal("failed-before-apply", func(r *journalRecord) {
			r.PrimaryError, r.CompletedAt = &primary, &completed
			r.Outcome = &outcome.Result{Rollback: outcome.None, CleanupComplete: true}
		}); err != nil {
			return err
		}
		return original
	}
	// The journal already says that the restore is in progress. A failure to
	// record the next phase must not keep the half-restored state live.
	journalErr := m.journal("rolling-back", func(r *journalRecord) { r.PrimaryError = &primary })
	residue, rollbackErr := m.applyRollback(rollback, snapshot, networkChange)
	completed := m.now().Unix()
	if rollbackErr != nil {
		detail := rollbackErr.Error()
		if err := m.journal("manual-recovery-required", func(r *journalRecord) {
			r.RollbackError, r.CompletedAt = &detail, &completed
			r.Outcome = &outcome.Result{Rollback: outcome.Attempted, RecoveryRequired: true}
		}); err != nil {
			rollbackErr = errors.Join(rollbackErr, err)
		}
		return causedErrorf(original, "Restore failed: %s; automatic rollback also failed; recover from %s: %s", original, rollback, rollbackErr)
	}
	if err := m.journal("failed-rolled-back", func(r *journalRecord) {
		r.CompletedAt = &completed
		r.Outcome = &outcome.Result{Rollback: outcome.Confirmed, CleanupComplete: residue == nil}
		if residue != nil {
			r.Errors = append(r.Errors, residue.Error())
		}
	}); err != nil {
		journalErr = errors.Join(journalErr, err)
	}
	if journalErr != nil {
		return causedErrorf(original, "Restore failed and was rolled back: %s; the restore journal could not be updated: %s", original, journalErr)
	}
	return original
}

// applyRollback returns as residue what it could not clean up after the
// previous state was back.
func (m *Manager) applyRollback(rollback string, snapshot UnitSnapshot, networkChange bool) (residue, err error) {
	// Runtime consumers restart only after verification; re-quiesce them so
	// rollback data cannot be overwritten mid-apply.
	current, err := m.fn.captureUnits(snapshot.units())
	if err != nil {
		return nil, err
	}
	if err := m.fn.stopUnits(current); err != nil {
		return nil, err
	}
	directory, cleanup, err := m.stateTempDir("nas-state-rollback.")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	staging, err := m.stageBundle(rollback, directory)
	if err != nil {
		return nil, err
	}
	manifest := restoreManifestForNetworkPolicy(staging.manifest, networkChange)
	if err := m.fn.applyExtracted(staging, manifest, true); outcome.IsCommitted(err) {
		residue = err
	} else if err != nil {
		return nil, err
	}
	if err := m.fn.verifyRestored(staging, manifest); err != nil {
		return nil, err
	}
	return residue, m.fn.reapplyConsumers(snapshot)
}
