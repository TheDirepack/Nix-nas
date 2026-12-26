package nasstate

import (
	"errors"
	"io/fs"
	"path/filepath"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/audit"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/restorerule"
	"github.com/TheDirepack/Nix-nas/go/internal/stateio"
	"github.com/TheDirepack/Nix-nas/go/internal/staterule"
)

// RestoreOptions selects the policy checks and absence handling of a restore.
type RestoreOptions struct {
	ConfirmHost            string
	AllowPartial           bool
	IncludeSensitive       bool
	RestoreAbsence         bool
	AllowNetworkDisconnect bool
}

type pathPolicy struct {
	uid, gid  int
	mode      fs.FileMode
	sensitive bool
}

// authorityRootPolicy resolves the code-owned root ownership and mode of a
// path authority.
func (m *Manager) authorityRootPolicy(authority Authority) (pathPolicy, error) {
	spec := authority.spec
	mode := fs.FileMode(0o750)
	if spec.Sensitive {
		mode = 0o700
	}
	if spec.Owner == nil || spec.Group == nil || spec.RootMode == nil {
		return pathPolicy{0, 0, mode, spec.Sensitive}, nil
	}
	uid, err := m.lookup.user(*spec.Owner)
	if err != nil {
		return pathPolicy{}, causedErrorf(err, "State authority %s owner does not exist: %s", spec.Name, *spec.Owner)
	}
	gid, err := m.lookup.group(*spec.Group)
	if err != nil {
		return pathPolicy{}, causedErrorf(err, "State authority %s group does not exist: %s", spec.Name, *spec.Group)
	}
	return pathPolicy{uid, gid, fs.FileMode(*spec.RootMode), spec.Sensitive}, nil
}

func (m *Manager) restorePath(source, destination string, authority Authority) error {
	if authority.AppendOnly() {
		return audit.Merge(destination, source)
	}
	policy, err := m.authorityRootPolicy(authority)
	if err != nil {
		return err
	}
	err = stateio.ReplaceAuthority(source, destination, policy.uid, policy.gid, policy.mode, policy.sensitive)
	if err == nil || outcome.IsCommitted(err) {
		return err
	}
	return causedErrorf(err, "%s", err.Error())
}

func removePath(path string) error {
	if err := stateio.RemoveAuthority(path); err != nil {
		return causedErrorf(err, "%s", err.Error())
	}
	return nil
}

// authorityIndex resolves manifest entries to code-owned registry authorities.
type authorityIndex struct {
	names       []string
	authorities []Authority
}

func (m *Manager) registryByName() (authorityIndex, error) {
	registry, err := m.cfg.Authorities()
	if err != nil {
		return authorityIndex{}, err
	}
	index := authorityIndex{make([]string, len(registry)), registry}
	for position, authority := range registry {
		index.names[position] = authority.Name().String()
	}
	if !restorerule.Unique(index.names) {
		return authorityIndex{}, stateErrorf("State authority names must be unique")
	}
	return index, nil
}

// lookup refuses a name outside the registry instead of defaulting to an
// empty authority.
func (index authorityIndex) lookup(name AuthorityName) (Authority, error) {
	position, ok := restorerule.Resolve(index.names, name.String())
	if !ok {
		return Authority{}, stateErrorf("State authority is not in the registry: %s", name)
	}
	return index.authorities[position], nil
}

// preflightRestoreAbsence rejects every absence conflict before any authority
// is changed, and before quiescing, because stopping a unit with
// CleanupOnExit=yes already mutates the live system.
func (m *Manager) preflightRestoreAbsence(manifest *Manifest, restoreAbsence bool) error {
	if restoreAbsence {
		return nil
	}
	registry, err := m.registryByName()
	if err != nil {
		return err
	}
	for _, entry := range manifest.Entries {
		authority, err := registry.lookup(entry.Name)
		if err != nil {
			return err
		}
		if entry.Status != StatusAbsent || authority.Kind() != KindPath || authority.AppendOnly() {
			continue
		}
		exists, err := pathExists(authority.Source())
		if err != nil {
			return err
		}
		if exists {
			return stateErrorf("Restoring absence for %s requires --restore-absence", entry.Name)
		}
	}
	return nil
}

func payloadPath(staging *Staging, entry Entry) (string, error) {
	if entry.Payload == nil {
		return "", stateErrorf("Captured authority is incomplete: %s", entry.Name)
	}
	return filepath.Join(staging.dir, filepath.FromSlash(entry.Payload.String())), nil
}

// applyExtracted returns an outcome.Error when every authority is replaced and
// only a clean-up or a directory sync failed.
func (m *Manager) applyExtracted(staging *Staging, manifest *Manifest, restoreAbsence bool) error {
	var residue error
	if err := m.preflightRestoreAbsence(manifest, restoreAbsence); err != nil {
		return err
	}
	registry, err := m.registryByName()
	if err != nil {
		return err
	}
	for _, entry := range manifest.Entries {
		authority, err := registry.lookup(entry.Name)
		if err != nil {
			return err
		}
		switch entry.Status {
		case StatusAbsent:
			exists, err := pathExists(authority.Source())
			if err != nil {
				return err
			}
			if exists && restoreAbsence && !authority.AppendOnly() {
				if err := removePath(authority.Source()); err != nil {
					return err
				}
			}
		case StatusCaptured:
			payload, err := payloadPath(staging, entry)
			if err != nil {
				return err
			}
			if err := m.restorePath(payload, authority.Source(), authority); outcome.IsCommitted(err) {
				residue = errors.Join(residue, err)
			} else if err != nil {
				return errors.Join(err, residue)
			}
		case StatusOmittedSensitive, StatusMissingRequired, StatusSkipped:
			continue
		default:
			return stateErrorf("Unknown status in restore authority: %s", entry.Name)
		}
	}
	return outcome.Committed("the state", residue)
}

func requireFreeSpace(path string, required int64) error {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return err
	}
	if required <= 0 {
		return nil
	}
	blockSize := int64(stat.Frsize)
	if blockSize <= 0 {
		return stateErrorf("Unable to determine filesystem block size under %s", path)
	}
	if stat.Bavail < uint64(staterule.Blocks(required, blockSize)) { // #nosec G115 -- Blocks is nonnegative.
		return stateErrorf("Insufficient free space under %s; need at least %d bytes", path, required)
	}
	return nil
}
