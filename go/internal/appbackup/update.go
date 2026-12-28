package appbackup

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/updaterule"
)

// Move is a resource whose data the new version of an application gets as a
// copy.
type Move struct {
	Resource string `json:"resource"`
	Previous Place  `json:"previous"`
	Copy     Place  `json:"copy"`
}

// UpdateRecord names what an update of an application left. It outlives a restart.
type UpdateRecord struct {
	SchemaVersion int               `json:"schemaVersion"`
	Application   string            `json:"application"`
	StartedAt     string            `json:"startedAt"`
	Before        map[string]string `json:"before"`
	After         map[string]string `json:"after"`
	Moves         []Move            `json:"moves"`
	// Proven is set after the new version became ready on the copies.
	Proven bool `json:"proven"`
}

func (move Move) mark() string {
	return strings.TrimPrefix(move.Copy.Dataset, original(move.Previous.Dataset)+".")
}

// PlanMoves names a new place for each resource and changes nothing.
func (restore Restore) PlanMoves(ctx context.Context, resources map[string]Place, now time.Time) ([]Move, error) {
	backend := openStorage(ctx, restore.StorageTools)
	mounts := backupstatus.ReadMountinfo(backupstatus.DefaultMountinfoPath)
	if len(mounts) == 0 {
		return nil, errors.New("the mount table cannot be read, so nothing shows whether a copy is complete")
	}
	moves := []Move{}
	for id, previous := range resources {
		place, _, err := restore.reserve(ctx, id, previous, now)
		if err != nil {
			return nil, err
		}
		if below := missedMounts(previous.Path, backupInventory{}, mounts); len(below) != 0 {
			return nil, fmt.Errorf("the copy of resource %q would miss the file system at %s", id, below[0])
		}
		if previous.Dataset != "" {
			children, err := backend.Children(previous.Dataset)
			if err != nil {
				return nil, err
			}
			if len(children) != 0 {
				return nil, fmt.Errorf("the copy of resource %q would miss the dataset %s", id, children[0])
			}
		}
		moves = append(moves, Move{Resource: id, Previous: previous, Copy: place})
	}
	return moves, nil
}

// CopyMoves copies the data of a stopped application. A failure leaves no copy.
func (restore Restore) CopyMoves(ctx context.Context, moves []Move) (err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, restore.dropCopies(ctx, moves))
		}
	}()
	backend := openStorage(ctx, restore.StorageTools)
	for _, move := range moves {
		if move.Previous.Dataset == "" {
			if err := os.Mkdir(move.Copy.Path, 0o700); err != nil {
				return err
			}
			if err := restore.fill(ctx, move.Previous.Path, move.Copy.Path); err != nil {
				return err
			}
			continue
		}
		settings, err := backend.VolumeSettings(move.Previous.Dataset)
		if err != nil {
			return err
		}
		if err := backend.CreateSnapshot(move.Previous.Dataset, move.mark()); err != nil {
			return err
		}
		if err := backend.Clone(move.Previous.Dataset, move.mark(), move.Copy.Dataset, move.Copy.Path, settings); err != nil {
			return err
		}
	}
	return nil
}

func (restore Restore) dropCopies(ctx context.Context, moves []Move) error {
	var failures []error
	for _, move := range moves {
		failures = append(failures, restore.dropCopy(ctx, move))
	}
	return errors.Join(failures...)
}

func (restore Restore) dropCopy(ctx context.Context, move Move) error {
	if err := restore.remove(ctx, move.Copy); err != nil || move.Previous.Dataset == "" {
		return err
	}
	return openStorage(context.WithoutCancel(ctx), restore.StorageTools).DestroySnapshot(move.Previous.Dataset, move.mark())
}

// dropPrevious removes the data of the version before. The copy takes over the
// older snapshots first.
func (restore Restore) dropPrevious(ctx context.Context, move Move) error {
	if move.Previous.Dataset == "" {
		return restore.remove(ctx, move.Previous)
	}
	backend := openStorage(context.WithoutCancel(ctx), restore.StorageTools)
	cloned, err := backend.ClonedFrom(move.Copy.Dataset, move.Previous.Dataset)
	if err == nil && cloned {
		err = backend.Promote(move.Copy.Dataset)
	}
	if err != nil {
		return err
	}
	if err := restore.remove(ctx, move.Previous); err != nil {
		return err
	}
	return backend.DestroySnapshot(move.Copy.Dataset, move.mark())
}

func (restore Restore) updateRecord(application string) string {
	return filepath.Join(restore.Updates, application+".json")
}

// PersistUpdate saves the record before the first change, and again after the
// new version became ready.
func (restore Restore) PersistUpdate(record UpdateRecord) error {
	record.SchemaVersion = 1
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return statefile.WritePrivate(restore.updateRecord(record.Application), append(raw, '\n'))
}

// LastUpdate reads the record of the last update of an application, or nil.
func (restore Restore) LastUpdate(application string) (*UpdateRecord, error) {
	path := restore.updateRecord(application)
	raw, err := statefile.Read(path, false)
	if err != nil || raw == nil {
		return nil, err
	}
	var record UpdateRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, fmt.Errorf("unable to read the record of the last update %s: %w", path, err)
	}
	valid := record.SchemaVersion == 1 && record.Application == application
	for _, move := range record.Moves {
		valid = valid && move.Copy.beside(move.Previous)
	}
	if !valid {
		return nil, fmt.Errorf("the record of the last update has an unsupported content: %s", path)
	}
	return &record, nil
}

// SettleUpdate removes what the last update of an application left and nothing
// needs any more. It returns the places that stay for the administrator.
func (restore Restore) SettleUpdate(ctx context.Context, application string, desired, applied func(id string) string) ([]string, error) {
	record, err := restore.LastUpdate(application)
	if err != nil || record == nil {
		return nil, err
	}
	kept := []string{}
	for _, move := range record.Moves {
		wanted, runs := desired(move.Resource), applied(move.Resource)
		own := original(move.Previous.Path) != move.Previous.Path
		drop := restore.dropCopy
		switch updaterule.Superseded(wanted, runs, move.Previous.Path, move.Copy.Path, own, record.Proven) {
		case updaterule.PlacePrevious:
			drop = restore.dropPrevious
		case updaterule.PlaceCopy:
		case updaterule.PlaceKeep:
			for _, place := range []string{move.Previous.Path, move.Copy.Path} {
				if place != wanted && place != runs {
					kept = append(kept, place)
				}
			}
			continue
		}
		if err := drop(ctx, move); err != nil {
			return nil, fmt.Errorf("the data that the last update of %s left cannot be removed: %w", application, err)
		}
	}
	unused, wanted := record.After, record.Before
	if record.Proven {
		unused, wanted = wanted, unused
	}
	for container, image := range unused {
		if image != wanted[container] {
			// Podman keeps an image that something else uses.
			_, _ = runBackupCommand(ctx, restore.Podman, "image", "rm", "--", image)
		}
	}
	return kept, statefile.Remove(restore.updateRecord(application))
}

// Digests lists the names that hold a digest of the local build of an image.
func (restore Restore) Digests(ctx context.Context, image string) ([]string, error) {
	out, err := runBackupCommand(ctx, restore.Podman, "image", "inspect", "--format", "{{json .RepoDigests}}", "--", image)
	if err != nil {
		return nil, err
	}
	var digests []string
	return digests, json.Unmarshal([]byte(cmp.Or(out, "null")), &digests)
}

// Pull fetches an image, so that the application stops only for its copy.
func (restore Restore) Pull(ctx context.Context, image string) error {
	_, err := runBackupCommand(ctx, restore.Podman, "pull", "--quiet", "--", image)
	return err
}
