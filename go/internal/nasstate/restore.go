package nasstate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/restorerule"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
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
		if entry.Status != StatusAbsent || authority.Kind() != KindPath {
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
			if exists && restoreAbsence {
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

func openNoFollow(path string) (*os.File, error) {
	// #nosec G304 -- opens the operator-selected bundle without following a final symlink.
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

func fileContentDigest(path string) (string, error) {
	file, err := openNoFollow(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// dirContentDigest hashes names and content of a tree while ignoring modes
// and ownership, which restore deliberately preserves locally.
func dirContentDigest(root string) (string, error) {
	sum := sha256.New()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		switch {
		case entry.IsDir():
			sum.Write([]byte("d\x00" + relative + "\x00"))
		case entry.Type().IsRegular():
			sum.Write([]byte("f\x00" + relative + "\x00"))
			file, err := openNoFollow(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(sum, file)
			if err := errors.Join(copyErr, file.Close()); err != nil {
				return err
			}
		default:
			return stateErrorf("State authority contains an unsupported object: %s", path)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func contentDigests(live, payload string) (liveDigest, payloadDigest string, comparable bool, err error) {
	liveInfo, err := os.Lstat(live)
	if err != nil {
		return "", "", false, err
	}
	payloadInfo, err := os.Lstat(payload)
	if err != nil {
		return "", "", false, err
	}
	switch {
	case liveInfo.Mode().IsRegular() && payloadInfo.Mode().IsRegular():
		if liveDigest, err = fileContentDigest(live); err == nil {
			payloadDigest, err = fileContentDigest(payload)
		}
	case liveInfo.IsDir() && payloadInfo.IsDir():
		if liveDigest, err = dirContentDigest(live); err == nil {
			payloadDigest, err = dirContentDigest(payload)
		}
	default:
		return "", "", false, nil
	}
	return liveDigest, payloadDigest, err == nil, err
}

// restoredContentMatches compares content while ignoring local ownership and
// mode policy: restore preserves the destination's modes, so a mode-only
// difference counts neither as drift nor as a failed restore.
func restoredContentMatches(live, payload string) (bool, error) {
	liveDigest, payloadDigest, comparable, err := contentDigests(live, payload)
	if err != nil {
		var state *StateError
		if errors.As(err, &state) {
			return false, nil
		}
		return false, err
	}
	return comparable && liveDigest == payloadDigest, nil
}

// verifyRestoredState re-hashes each restored authority and compares it with
// the bundle payload; a failure triggers rollback before the journal commits.
func (m *Manager) verifyRestoredState(staging *Staging, manifest *Manifest) error {
	registry, err := m.registryByName()
	if err != nil {
		return err
	}
	for _, entry := range manifest.Entries {
		if entry.Status != StatusCaptured {
			continue
		}
		authority, err := registry.lookup(entry.Name)
		if err != nil {
			return err
		}
		exists, err := pathExists(authority.Source())
		if err != nil {
			return err
		}
		if !exists {
			return stateErrorf("Post-restore validation failed for %s: restored path is missing at %s", entry.Name, authority.Source())
		}
		payload, err := payloadPath(staging, entry)
		if err != nil {
			return err
		}
		current, expected, comparable, err := contentDigests(authority.Source(), payload)
		if err != nil {
			return err
		}
		if !comparable {
			return stateErrorf("Post-restore validation failed for %s: restored kind mismatch", entry.Name)
		}
		if current != expected {
			return stateErrorf("Post-restore validation failed for %s: digest mismatch", entry.Name)
		}
	}
	return nil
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

func isNetworkAuthority(name AuthorityName) bool {
	return name.String() == "networkmanager" || name.String() == "firewall"
}

// requireNetworkRestoreAcknowledgement demands acknowledgement for changed or
// unreadable network authorities.
func (m *Manager) requireNetworkRestoreAcknowledgement(staging *Staging, manifest *Manifest, allowed bool) (bool, error) {
	registry, err := m.registryByName()
	if err != nil {
		return false, err
	}
	for _, entry := range manifest.Entries {
		if !isNetworkAuthority(entry.Name) {
			continue
		}
		authority, err := registry.lookup(entry.Name)
		if err != nil {
			return false, err
		}
		var changed bool
		var comparisonErr error
		switch entry.Status {
		case StatusAbsent:
			changed, comparisonErr = pathExists(authority.Source())
		case StatusCaptured:
			var payload string
			if payload, comparisonErr = payloadPath(staging, entry); comparisonErr == nil {
				var matches bool
				matches, comparisonErr = m.fn.contentMatches(authority.Source(), payload)
				changed = !matches
			}
		case StatusOmittedSensitive, StatusMissingRequired, StatusSkipped:
			continue
		default:
			return false, stateErrorf("Unknown status in network authority: %s", entry.Name)
		}
		if comparisonErr != nil {
			changed = true
		}
		if !changed {
			continue
		}
		if allowed {
			return true, nil
		}
		message := "Network configuration restore can disconnect administration; use --allow-network-disconnect only with working out-of-band recovery"
		if comparisonErr != nil {
			message += " (" + entry.Name.String() + ": " + comparisonErr.Error() + ")"
		}
		return false, causedErrorf(comparisonErr, "%s", message)
	}
	return false, nil
}

// restoreManifestForNetworkPolicy freezes excluded network authorities across
// apply, verification and compensation, so a later external network edit is
// not overwritten without acknowledgement.
func restoreManifestForNetworkPolicy(manifest *Manifest, networkChange bool) *Manifest {
	if networkChange {
		return manifest
	}
	frozen := *manifest
	frozen.Entries = make([]Entry, len(manifest.Entries))
	for index, entry := range manifest.Entries {
		if isNetworkAuthority(entry.Name) {
			entry.Status = StatusSkipped
		}
		frozen.Entries[index] = entry
	}
	return &frozen
}

// --- journal and rollback inventory ---

// journalRecord is the restore journal. Unknown fields make the journal
// unrecognized, which blocks restore and pruning until inspected.
type journalRecord struct {
	SchemaVersion          int             `json:"schemaVersion"`
	Workflow               string          `json:"workflow"`
	Status                 string          `json:"status"`
	UpdatedAt              int64           `json:"updatedAt"`
	RestoreID              *RestoreID      `json:"restoreId,omitempty"`
	Bundle                 *string         `json:"bundle,omitempty"`
	StartedAt              *int64          `json:"startedAt,omitempty"`
	CompletedAt            *int64          `json:"completedAt,omitempty"`
	ExpandedBytes          *int64          `json:"expandedBytes,omitempty"`
	RollbackBundle         *string         `json:"rollbackBundle,omitempty"`
	UnitSnapshot           map[string]bool `json:"unitSnapshot,omitempty"`
	Errors                 []string        `json:"errors,omitempty"`
	Outcome                *outcome.Result `json:"outcome,omitempty"`
	PrimaryError           *string         `json:"primaryError,omitempty"`
	RollbackError          *string         `json:"rollbackError,omitempty"`
	RecoveryAcknowledgedAt *int64          `json:"recoveryAcknowledgedAt,omitempty"`
	Evidence               *string         `json:"evidence,omitempty"`
}

var restoreTerminalStatuses = map[string]bool{
	// Nothing on the appliance changes before the writers are stopped.
	"preparing": true, "capturing-rollback": true, "rollback-captured": true,
	"failed": true, "failed-before-apply": true, "failed-rolled-back": true, "skipped-unchanged": true,
	"committed": true, "recovery-acknowledged": true,
}

// loadRestoreJournal returns the stored record; a missing journal is the
// zero record.
func (m *Manager) loadRestoreJournal() (journalRecord, error) {
	raw, err := os.ReadFile(m.cfg.RestoreJournal)
	if errors.Is(err, fs.ErrNotExist) {
		return journalRecord{}, nil
	}
	unrecognized := func(cause error) (journalRecord, error) {
		return journalRecord{}, causedErrorf(cause, "Unrecognized restore journal; preserve and inspect %s", m.cfg.RestoreJournal)
	}
	if err != nil {
		return unrecognized(err)
	}
	var record journalRecord
	if err := decodeStrict(raw, &record); err != nil {
		return unrecognized(err)
	}
	if record.SchemaVersion != 1 || record.Workflow != "state-restore" || record.Status == "" {
		return unrecognized(nil)
	}
	return record, nil
}

// unresolved treats unknown and interrupted phases as unresolved: they
// cannot prove compensation completed.
func (r journalRecord) unresolved() bool {
	return r.Status != "" && !restoreTerminalStatuses[r.Status]
}

func (m *Manager) requireResolvedRestore() error {
	record, err := m.loadRestoreJournal()
	if err != nil {
		return err
	}
	if record.unresolved() {
		return stateErrorf("Unresolved state restore; inspect %s, recover and use acknowledge-recovery", m.cfg.RestoreJournal)
	}
	return nil
}

func (m *Manager) restoreJournalUpdate(status string, apply func(*journalRecord)) error {
	record, err := m.loadRestoreJournal()
	if err != nil {
		return err
	}
	if status == "preparing" {
		if record.unresolved() {
			return stateErrorf("Unresolved state restore; inspect %s, recover and use acknowledge-recovery", m.cfg.RestoreJournal)
		}
		record = journalRecord{}
	}
	record.SchemaVersion, record.Workflow, record.Status = 1, "state-restore", status
	record.UpdatedAt = m.now().Unix()
	if apply != nil {
		apply(&record)
	}
	return opjournal.AtomicWriteJSON(m.cfg.RestoreJournal, record, 0o600)
}

func (m *Manager) journal(status string, apply func(*journalRecord)) error {
	return m.fn.journalUpdate(status, apply)
}

// AckResult reports an acknowledged recovery.
type AckResult struct {
	OK       bool      `json:"ok"`
	Restore  RestoreID `json:"restoreId"`
	Evidence string    `json:"evidence"`
}

func (m *Manager) acknowledgeRestoreRecovery(restoreID, confirmHost string) (AckResult, error) {
	if err := m.requireRoot(); err != nil {
		return AckResult{}, err
	}
	id, err := NewRestoreID(restoreID)
	if err != nil {
		return AckResult{}, err
	}
	previous, err := m.loadRestoreJournal()
	if err != nil {
		return AckResult{}, err
	}
	host, err := m.hostname()
	if err != nil {
		return AckResult{}, err
	}
	if !previous.unresolved() || previous.RestoreID == nil || *previous.RestoreID != id || confirmHost != host {
		return AckResult{}, stateErrorf("Recovery acknowledgement requires the unresolved restore ID and current hostname")
	}
	journalDir := filepath.Dir(m.cfg.RestoreJournal)
	evidence := filepath.Join(journalDir, "restore-recovery", id.String()+".json")
	// Persist the archive and its new directory entry before releasing recovery protection.
	if err := opjournal.AtomicWriteJSON(evidence, previous, 0o600); err != nil {
		return AckResult{}, err
	}
	if err := m.fn.syncDirectory(journalDir); err != nil {
		return AckResult{}, err
	}
	now := m.now().Unix()
	if err := m.journal("recovery-acknowledged", func(r *journalRecord) {
		r.RecoveryAcknowledgedAt, r.Evidence = &now, &evidence
	}); err != nil {
		return AckResult{}, err
	}
	return AckResult{true, id, evidence}, nil
}

type rollbackFile struct {
	path     string
	size     int64
	modified time.Time
}

func (m *Manager) rollbackFiles() ([]rollbackFile, error) {
	matches, err := filepath.Glob(filepath.Join(m.cfg.RollbackRoot, "rollback-*.tar.gz"))
	if err != nil {
		return nil, err
	}
	files := make([]rollbackFile, 0, len(matches))
	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil {
			return nil, err
		}
		files = append(files, rollbackFile{match, info.Size(), info.ModTime()})
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].modified.After(files[j].modified) })
	return files, nil
}

func resolved(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	if absolute, err := filepath.Abs(path); err == nil {
		return absolute
	}
	return path
}

func (m *Manager) pruneRollbacks(keep string) error {
	journal, err := m.loadRestoreJournal()
	if err != nil {
		return err
	}
	pinned := ""
	if keep != "" {
		pinned = resolved(keep)
	}
	if journal.unresolved() && journal.RollbackBundle != nil && *journal.RollbackBundle != "" {
		pinned = resolved(*journal.RollbackBundle)
	}
	files, err := m.rollbackFiles()
	if err != nil {
		return err
	}
	now := m.now()
	for index, item := range files {
		tooOld := setuprule.Expired(max(0, now.UnixNano()), max(0, item.modified.UnixNano()), m.cfg.RollbackRetainSeconds)
		if restorerule.Prune(int64(index), m.cfg.RollbackRetainCount, pinned != "" && resolved(item.path) == pinned, tooOld) {
			if err := os.Remove(item.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// RollbackInfo describes one retained rollback bundle.
type RollbackInfo struct {
	Path       string `json:"path"`
	Bytes      int64  `json:"bytes"`
	ModifiedAt int64  `json:"modifiedAt"`
}

// RollbackInventory lists the retained rollback bundles and the policy.
type RollbackInventory struct {
	Root             string         `json:"root"`
	RetentionCount   int64          `json:"retentionCount"`
	RetentionSeconds int64          `json:"retentionSeconds"`
	Bundles          []RollbackInfo `json:"bundles"`
}

func (m *Manager) rollbackInventory() (RollbackInventory, error) {
	if err := m.secureRollbackRoot(); err != nil {
		return RollbackInventory{}, err
	}
	files, err := m.rollbackFiles()
	if err != nil {
		return RollbackInventory{}, err
	}
	bundles := make([]RollbackInfo, 0, len(files))
	for _, item := range files {
		bundles = append(bundles, RollbackInfo{item.path, item.size, item.modified.Unix()})
	}
	return RollbackInventory{m.cfg.RollbackRoot, m.cfg.RollbackRetainCount, m.cfg.RollbackRetainSeconds, bundles}, nil
}
