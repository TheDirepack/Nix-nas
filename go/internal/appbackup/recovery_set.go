package appbackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/stateio"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
)

// RecoverySet describes what one backup holds to rebuild the appliance, and
// ties the parts to the system generation and desired state they were made
// with. It is stored inside the backup that it describes.
type RecoverySet struct {
	SchemaVersion int                `json:"schemaVersion"`
	CreatedAt     string             `json:"createdAt"`
	Host          recoverySetHost    `json:"host"`
	System        recoverySetSystem  `json:"system"`
	Parts         []recoveryPart     `json:"parts"`
	Applications  []recoveryResource `json:"applications"`
	NotIncluded   []string           `json:"notIncluded"`
}

type recoverySetHost struct {
	Name string `json:"name"`
	// ID is networking.hostId; the pool of a replacement host needs it.
	ID string `json:"id"`
}

type recoverySetSystem struct {
	Version string `json:"version"`
	// Generation is the store path that ran. The backup holds its
	// configuration, not the store.
	Generation string `json:"generation"`
	// DesiredRevision is empty when no desired state was applied since the boot.
	DesiredRevision string `json:"desiredRevision"`
}

type recoveryPart struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Digest covers names, modes and content. It is empty when the part could
	// not be read, which makes the set incomplete.
	Digest string `json:"digest"`
	// Live marks a file that its owner can change while Restic reads it.
	Live bool `json:"live"`
}

// recoveryResource is application data in the backup. Restic itself checks the
// content of a snapshot.
type recoveryResource struct {
	ID          string `json:"id"`
	Consistency string `json:"consistency"`
	Path        string `json:"path"`
	// Data is the directory in the backup. It is empty when the backup does not
	// hold the resource.
	Data    string   `json:"data"`
	Writers []Writer `json:"writers"`
}

var notIncluded = []string{
	"shares and personal folders",
	"images and disks of applications that declare no backup",
	"the ZFS pool layout, its properties and its other snapshots",
	"the packages of the system generation",
	"the password of the backup repository",
}

func (part *recoveryPart) measure(root string) error {
	digest, err := stateio.DigestPath(filepath.Join(root, part.Path))
	if err != nil {
		return fmt.Errorf("%s cannot be read: %w", part.Name, err)
	}
	part.Digest = digest
	return nil
}

func readRecoverySet(path string) (set RecoverySet, err error) {
	raw, err := statefile.Read(path, true)
	if err == nil {
		err = json.Unmarshal(raw, &set)
	}
	if err != nil {
		return set, fmt.Errorf("unable to read the recovery set: %w", err)
	}
	if set.SchemaVersion != 1 || len(set.Parts) == 0 {
		return set, errors.New("the recovery set has an unsupported schema")
	}
	return set, nil
}

// verifyRecoverySet compares the restored parts with the set. A live part that
// changed during the backup is returned as a note.
func (verifier restoreVerifier) verifyRecoverySet(path string) (notes []string, err error) {
	set, err := readRecoverySet(path)
	if err != nil {
		return nil, err
	}
	var failures []error
	for _, part := range set.Parts {
		if part.Digest == "" {
			failures = append(failures, fmt.Errorf("%s is missing from the recovery set", part.Name))
			continue
		}
		if _, err := verifier.restoredPath(part.Path, part.Name); err != nil {
			failures = append(failures, err)
			continue
		}
		restored := part
		if err := restored.measure(verifier.resolved); err != nil {
			failures = append(failures, err)
		} else if restored.Digest != part.Digest && part.Live {
			notes = append(notes, part.Name+" changed while the backup ran")
		} else if restored.Digest != part.Digest {
			failures = append(failures, fmt.Errorf("%s differs from what was backed up", part.Name))
		}
	}
	return notes, errors.Join(failures...)
}

// describe adds what the current run prepared for the applications.
func (set *RecoverySet) describe(ctx context.Context, sources RecoverySources, state runtimeState) error {
	inventory, err := loadInventory(sources.Inventory)
	if err != nil {
		return err
	}
	snapshots := map[string]string{}
	for _, snapshot := range state.Snapshots {
		snapshots[snapshot.Dataset] = snapshot.Name
	}
	for _, resource := range inventory.Resources {
		entry := recoveryResource{ID: resource.ID, Consistency: resource.Consistency, Path: resource.Path,
			Data: resource.Path, Writers: identify(ctx, sources.Podman, resource.Writers)}
		switch {
		case resource.NativeDump != nil:
			entry.Path = resource.NativeDump.ArtifactPath
			entry.Data = entry.Path
		case resource.Consistency == "zfs-snapshot" && resource.Dataset != nil:
			// Without its snapshot the resource is not in this backup.
			entry.Path, entry.Data = "", ""
			if name := snapshots[*resource.Dataset]; name != "" {
				entry.Path = *resource.Dataset + "@" + name
				entry.Data = storage.SnapshotPath(resource.Path, name)
			}
		}
		set.Applications = append(set.Applications, entry)
	}
	return nil
}

// RecoverySources are the files that describe the running appliance.
type RecoverySources struct{ System, Plan, Inventory, State, Podman string }

func appliedRevision(plan string) (string, error) {
	raw, err := os.ReadFile(plan) // #nosec G304 -- fixed by the unit
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil // Nothing was applied since the start.
	}
	var applied struct{ DesiredRevision string }
	if err == nil {
		err = json.Unmarshal(raw, &applied)
	}
	return applied.DesiredRevision, err
}

func NewRecoverySet() *RecoverySet {
	return &RecoverySet{SchemaVersion: 1, CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Applications: []recoveryResource{}, NotIncluded: notIncluded}
}

// AddPart takes NAME=PATH.
func (set *RecoverySet) AddPart(value string, live bool) error {
	name, path, ok := strings.Cut(value, "=")
	if !ok || name == "" {
		return errors.New("expected NAME=PATH")
	}
	path, err := statefile.SafePath(path, "recovery set part "+name)
	set.Parts = append(set.Parts, recoveryPart{Name: name, Path: path, Live: live})
	return err
}

// Write measures the parts and writes the set. It writes an incomplete set too
// and returns what is missing.
func (set *RecoverySet) Write(ctx context.Context, output string, sources RecoverySources) error {
	var failures []error
	generation, err := filepath.EvalSymlinks(sources.System)
	set.System.Generation, failures = generation, append(failures, err)
	revision, err := appliedRevision(sources.Plan)
	set.System.DesiredRevision, failures = revision, append(failures, err)
	prepared, _, err := Runtime{State: sources.State}.readState()
	failures = append(failures, err, set.describe(ctx, sources, prepared))
	for i := range set.Parts {
		// Restic also stores the target of a configured link.
		if resolved, err := filepath.EvalSymlinks(set.Parts[i].Path); err == nil && set.Parts[i].Live {
			set.Parts[i].Path = resolved
		}
		failures = append(failures, set.Parts[i].measure("/"))
	}
	slices.SortFunc(set.Parts, func(a, b recoveryPart) int { return strings.Compare(a.Name, b.Name) })
	raw, err := json.MarshalIndent(set, "", "  ")
	if err == nil {
		err = statefile.Write(output, append(raw, '\n'), 0o600)
	}
	return errors.Join(append(failures, err)...)
}
