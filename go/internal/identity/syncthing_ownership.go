package identity

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const (
	ownershipVersion = 2
	journalVersion   = 1

	phasePrepared  = "prepared"
	phaseMutated   = "mutated"
	phaseCommitted = "committed"
)

var journalPhases = map[string]identityrule.Phase{
	phasePrepared: identityrule.Prepared, phaseMutated: identityrule.Mutated, phaseCommitted: identityrule.Committed,
}

// ownership records which Syncthing objects this appliance owns.
type ownership struct {
	SchemaVersion int        `json:"schemaVersion"`
	Generation    string     `json:"generation"`
	Folders       []FolderID `json:"folders"`
	Devices       []DeviceID `json:"devices"`
}

func emptyOwnership() ownership {
	return ownership{SchemaVersion: ownershipVersion, Folders: []FolderID{}, Devices: []DeviceID{}}
}

func ownershipOf(generation string, desired DesiredSet, retained []DeviceID) ownership {
	state := ownership{SchemaVersion: ownershipVersion, Generation: generation, Folders: []FolderID{}, Devices: []DeviceID{}}
	for id := range desired.Folders {
		state.Folders = append(state.Folders, id)
	}
	devices := map[DeviceID]struct{}{}
	for id := range desired.Devices {
		devices[id] = struct{}{}
	}
	for _, id := range retained {
		devices[id] = struct{}{}
	}
	for id := range devices {
		state.Devices = append(state.Devices, id)
	}
	sort.Slice(state.Folders, func(i, j int) bool { return state.Folders[i].s < state.Folders[j].s })
	sort.Slice(state.Devices, func(i, j int) bool { return state.Devices[i].s < state.Devices[j].s })
	return state
}

func ownershipEqual(a, b ownership) bool {
	return a.SchemaVersion == b.SchemaVersion && a.Generation == b.Generation &&
		slices.Equal(a.Folders, b.Folders) && slices.Equal(a.Devices, b.Devices)
}

type reconcileJournal struct {
	SchemaVersion   int        `json:"schemaVersion"`
	Phase           string     `json:"phase"`
	Generation      string     `json:"generation"`
	PreviousState   ownership  `json:"previousState"`
	Desired         DesiredSet `json:"desired"`
	RetainedDevices []DeviceID `json:"retainedDevices,omitempty"`
	// Objects of an earlier interrupted run that neither state names.
	InterruptedFolders []FolderID `json:"interruptedFolders,omitempty"`
	InterruptedDevices []DeviceID `json:"interruptedDevices,omitempty"`
}

// loadOwnership reads the ownership state; an absent file is empty ownership.
func loadOwnership(cfg Config) (ownership, error) {
	text, err := readBoundedText(cfg.StatePath.String(), 16<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return emptyOwnership(), nil
	}
	if err != nil {
		return ownership{}, err
	}
	var state ownership
	if err := decodeStrict([]byte(text), &state); err != nil || state.SchemaVersion != ownershipVersion ||
		state.Folders == nil || state.Devices == nil {
		return ownership{}, syncErr("Invalid identity sync state: %s", cfg.StatePath)
	}
	return state, nil
}

func loadReconcileJournal(cfg Config) (*reconcileJournal, error) {
	text, err := readBoundedText(cfg.SyncthingJournalPath.String(), 64<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	invalid := syncErr("Invalid Syncthing reconciliation journal: %s", cfg.SyncthingJournalPath)
	if err != nil {
		return nil, invalid
	}
	var journal reconcileJournal
	if err := decodeStrict([]byte(text), &journal); err != nil || journal.SchemaVersion != journalVersion ||
		journal.Desired.Folders == nil || journal.Desired.Devices == nil || journal.PreviousState.Folders == nil ||
		journal.PreviousState.Devices == nil {
		return nil, invalid
	}
	if _, known := journalPhases[journal.Phase]; !known {
		return nil, invalid
	}
	return &journal, nil
}

func removeFileDurable(path string) error {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return nascommon.FsyncDirectory(filepath.Dir(path))
}

// SyncthingGeneration identifies a desired configuration.
func SyncthingGeneration(desired DesiredSet) (string, error) {
	payload, err := json.Marshal(desired)
	if err != nil {
		return "", err
	}
	return sha256Hex(payload), nil
}

// InterruptedOwnership returns objects recorded by an interrupted run and
// repairs the state file when the journal committed before the state did.
func (r *SyncthingReconciler) InterruptedOwnership(state ownership) (map[string]struct{}, map[DeviceID]struct{}, error) {
	journal, err := loadReconcileJournal(r.Cfg)
	if err != nil {
		return nil, nil, err
	}
	if journal == nil {
		return map[string]struct{}{}, map[DeviceID]struct{}{}, nil
	}
	generation, err := SyncthingGeneration(journal.Desired)
	if err != nil {
		return nil, nil, err
	}
	next := ownershipOf(journal.Generation, journal.Desired, journal.RetainedDevices)
	written := ownershipEqual(state, next)
	switch identityrule.DecideInterrupted(journalPhases[journal.Phase], journal.Generation == generation, ownershipEqual(journal.PreviousState, state), written) {
	case identityrule.AdoptCommitted:
		// The journal commits before the state write, so a crash between them
		// leaves the state stale.
		if !written {
			if err := r.write(r.Cfg.StatePath, next); err != nil {
				return nil, nil, err
			}
		}
		return folderKeySet(journal.Desired.Folders), deviceKeySet(journal.Desired.Devices), nil
	case identityrule.DropFinished:
		if err := removeFileDurable(r.Cfg.SyncthingJournalPath.String()); err != nil {
			return nil, nil, err
		}
		return map[string]struct{}{}, map[DeviceID]struct{}{}, nil
	case identityrule.RefuseGeneration:
		return nil, nil, syncErr("Syncthing reconciliation journal generation does not match its desired configuration")
	case identityrule.RefuseState:
		return nil, nil, syncErr("Syncthing reconciliation journal does not match committed ownership state")
	case identityrule.ResumeInterrupted:
	}
	folders, devices := folderKeySet(journal.Desired.Folders), deviceKeySet(journal.Desired.Devices)
	for _, id := range journal.InterruptedFolders {
		folders[id.s] = struct{}{}
	}
	for _, id := range journal.InterruptedDevices {
		devices[id] = struct{}{}
	}
	return folders, devices, nil
}
