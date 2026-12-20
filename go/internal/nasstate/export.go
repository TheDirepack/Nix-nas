package nasstate

import (
	"errors"
	"os"
	"path/filepath"
)

func (m *Manager) exportBundle(output string, includeSensitive bool, quiesce *bool) (manifest *Manifest, err error) {
	if err := m.requireRoot(); err != nil {
		return nil, err
	}
	registry, err := m.cfg.Authorities()
	if err != nil {
		return nil, err
	}
	// #nosec G301 -- the operator chooses where the bundle is written
	if err := os.MkdirAll(filepath.Dir(output), 0o777); err != nil {
		return nil, err
	}
	epoch, err := NewSnapshotEpoch(randomHex(16))
	if err != nil {
		return nil, err
	}
	startedAt := m.now().Unix()
	var quiescedUnits []string
	var unitSnapshot UnitSnapshot
	shouldQuiesce := m.shouldQuiesceExport()
	if quiesce != nil {
		shouldQuiesce = *quiesce
	}
	if shouldQuiesce {
		if quiescedUnits, err = m.fn.exportUnits(); err != nil {
			return nil, err
		}
		if unitSnapshot, err = m.fn.captureUnits(quiescedUnits); err != nil {
			return nil, err
		}
	}
	stopFailed := false
	defer func() {
		if len(unitSnapshot) == 0 {
			return
		}
		restore := unitSnapshot
		if stopFailed {
			// A stop can affect dependencies outside the set of attempted units.
			restore = make(UnitSnapshot, 0, len(unitSnapshot))
			for _, unit := range unitSnapshot {
				if unit.Active {
					restore = append(restore, unit)
				}
			}
		}
		recovery := m.fn.restoreUnits(restore)
		switch {
		case recovery == nil:
		case err != nil:
			err = causedErrorf(errors.Join(err, recovery), "State export failed: %s; service recovery also failed: %s", err, recovery)
		default:
			manifest, err = nil, recovery
		}
	}()
	if shouldQuiesce {
		if err := m.fn.stopUnits(unitSnapshot); err != nil {
			stopFailed = true
			return nil, err
		}
	}
	if len(quiescedUnits) > 0 {
		if err := m.fn.prepareDatabase(registry, unitSnapshot); err != nil {
			return nil, err
		}
	}
	staging, cleanup, err := m.stateTempDir("nas-state-export.")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	payloadRoot := filepath.Join(staging, PayloadRoot)
	if err := os.Mkdir(payloadRoot, 0o700); err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(registry))
	for _, authority := range registry {
		entry, err := m.captureAuthority(authority, staging, includeSensitive)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	digest, err := RegistryDigest(registry)
	if err != nil {
		return nil, err
	}
	host, err := m.hostname()
	if err != nil {
		return nil, err
	}
	units := make([]UnitName, 0, len(quiescedUnits))
	for _, unit := range quiescedUnits {
		name, err := NewUnitName(unit)
		if err != nil {
			return nil, err
		}
		units = append(units, name)
	}
	manifest = &Manifest{
		SchemaVersion: SchemaVersion, RegistryVersion: RegistryVersion, RegistryDigest: digest,
		ProducerVersion: m.cfg.ProducerVersion, SourceRevision: m.cfg.SourceRevision, CreatedAt: m.now().Unix(),
		HostName: host, SnapshotEpoch: epoch, SnapshotStartedAt: startedAt, SnapshotCompletedAt: m.now().Unix(),
		QuiescedUnits: units, IncludeSensitive: includeSensitive, Complete: completeEntries(entries),
		SignatureAlgorithm: "hmac-sha256", Entries: entries,
	}
	if err := m.writeManifest(staging, manifest); err != nil {
		return nil, err
	}
	if err := m.validateStagingLimits(staging); err != nil {
		return nil, err
	}
	if err := m.publishBundle(staging, output); err != nil {
		return nil, err
	}
	return manifest, nil
}

func (m *Manager) captureAuthority(authority Authority, staging string, includeSensitive bool) (Entry, error) {
	name := authority.Name().String()
	payloadName, err := NewMemberName(PayloadRoot + "/" + name)
	if err != nil {
		return Entry{}, err
	}
	target := filepath.Join(staging, PayloadRoot, name)
	entry := Entry{Name: authority.Name(), Source: authority.Source(), Kind: authority.Kind(), Sensitive: authority.Sensitive()}
	if authority.Sensitive() && !includeSensitive {
		entry.Status = StatusOmittedSensitive
		return entry, nil
	}
	var comparison *Digest
	if authority.Kind() == KindDatabase {
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return entry, err
		}
		if err := m.fn.dumpDatabase(target); err != nil {
			return entry, err
		}
		if err := os.Chmod(target, 0o600); err != nil {
			return entry, err
		}
		text, err := m.fn.databaseDigest()
		if err != nil {
			return entry, err
		}
		digest, err := NewDigest(text)
		if err != nil {
			return entry, err
		}
		comparison = &digest
	} else {
		exists, err := pathExists(authority.Source())
		if err != nil {
			return entry, err
		}
		if !exists {
			entry.Status = StatusMissingRequired
			if authority.Optional() {
				entry.Status = StatusAbsent
			}
			return entry, nil
		}
		if err := copyAuthority(authority.Source(), target); err != nil {
			return entry, err
		}
	}
	text, err := hashPath(target)
	if err != nil {
		return entry, err
	}
	digest, err := NewDigest(text)
	if err != nil {
		return entry, err
	}
	entry.Status, entry.Payload, entry.Digest, entry.ComparisonDigest = StatusCaptured, &payloadName, &digest, comparison
	return entry, nil
}

func (m *Manager) publishBundle(staging, output string) (err error) {
	temporary := filepath.Join(filepath.Dir(output), "."+filepath.Base(output)+"."+randomHex(6))
	// #nosec G304 -- temporary is derived from the operator-selected output and created exclusively.
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		_ = file.Close()
		if err != nil {
			_ = os.Remove(temporary)
		}
	}()
	if err = writeBundleArchive(file, staging); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if _, err = m.expandedBundleSize(temporary); err != nil {
		return err
	}
	if err = os.Chmod(temporary, 0o600); err != nil {
		return err
	}
	if err = os.Rename(temporary, output); err != nil {
		return err
	}
	return m.fn.syncDirectory(filepath.Dir(output))
}
