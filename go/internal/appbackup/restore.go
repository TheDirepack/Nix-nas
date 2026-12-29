package appbackup

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/restorerule"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Restore brings the data of one resource back beside the present data. The
// caller then names the new place in the desired state, so an interruption
// never leaves a mixture of both.
type Restore struct {
	// Applied is the last generation that was started completely.
	Applied string
	// RecoverySet is its path in the backup.
	RecoverySet string
	// Record names the last restore. It outlives a restart.
	Record string
	// Updates is the directory with a record for each updated application.
	Updates                    string
	StorageTools, Podman, Copy string
}

// Place is where a resource keeps its data.
type Place struct {
	Path    string `json:"path"`
	Dataset string `json:"dataset,omitempty"`
}

type restoreRecord struct {
	SchemaVersion int    `json:"schemaVersion"`
	Resource      string `json:"resource"`
	Source        string `json:"source"`
	StartedAt     string `json:"startedAt"`
	Previous      Place  `json:"previous"`
	Restored      Place  `json:"restored"`
	// Complete is set after the copy is on the disk and before the desired state
	// names it.
	Complete bool `json:"complete"`
}

type writerMatch struct {
	Application string `json:"application"`
	Container   string `json:"container,omitempty"`
	Backup      string `json:"backupImage"`
	BackupID    string `json:"backupImageId,omitempty"`
	Applied     string `json:"appliedImage"`
	AppliedID   string `json:"appliedImageId,omitempty"`
}

// Comparison says whether the data of a backup belongs to the applied version
// of its application.
type Comparison struct {
	Resource        string        `json:"resource"`
	BackupCreatedAt string        `json:"backupCreatedAt"`
	BackupRevision  string        `json:"backupRevision"`
	AppliedRevision string        `json:"appliedRevision"`
	SameVersion     bool          `json:"sameVersion"`
	Writers         []writerMatch `json:"writers"`
	Message         string        `json:"message"`
	Source          string        `json:"source"`
	// Current is the place that the applied state names.
	Current Place `json:"current"`
	match   restorerule.Match
}

// A restored copy has the name of its original, the mark and the time.
const (
	copyMark = ".copy-"
	copyTime = "20060102T150405Z"
)

// original is the name before an earlier restore marked it.
func original(name string) string {
	if i := strings.LastIndex(name, copyMark); i > 0 {
		// Parse also takes a fraction of a second, which no restore writes.
		mark := name[i+len(copyMark):]
		if at, err := time.Parse(copyTime, mark); err == nil && at.Format(copyTime) == mark {
			return name[:i]
		}
	}
	return name
}

func (restore Restore) applied() (backupInventory, error) {
	inventory, err := loadInventory(filepath.Join(restore.Applied, "backup-resources.json"))
	if errors.Is(err, os.ErrNotExist) {
		err = errors.New("no desired state is applied since the start; run nas-managed-services-control reconcile first")
	}
	return inventory, err
}

func (inventory backupInventory) find(id string) (resource backupResource, found bool) {
	for _, entry := range inventory.Resources {
		if entry.ID == id {
			return entry, true
		}
	}
	return resource, false
}

func (resource backupResource) place() Place {
	place := Place{Path: resource.Path}
	if resource.Dataset != nil {
		place.Dataset = *resource.Dataset
	}
	return place
}

// Compare finds the data of a resource in a restored backup, or takes the
// directory itself when it is not one, and changes nothing.
func (restore Restore) Compare(ctx context.Context, id, directory string) (result Comparison, err error) {
	inventory, err := restore.applied()
	if err != nil {
		return result, err
	}
	resource, found := inventory.find(id)
	if !found {
		return result, fmt.Errorf("the applied state has no resource %q with a backup", id)
	}
	if resource.Scope != "system" {
		return result, fmt.Errorf("resource %q has one directory per user or instance; restore the files of each one by hand", id)
	}
	if resource.NativeDump != nil {
		return result, fmt.Errorf("the backup of resource %q is a dump; import it with the tools of the application", id)
	}
	result = Comparison{Resource: id, Current: resource.place(), Writers: []writerMatch{}}
	if result.AppliedRevision, err = appliedRevision(filepath.Join(restore.Applied, "plan.json")); err != nil {
		return result, err
	}
	recorded, err := restore.locate(&result, directory)
	if err != nil {
		return result, err
	}
	// cp would follow its own output, and the live data is no backup.
	if rootedfs.Beneath(result.Source, resource.Path) {
		return result, fmt.Errorf("%s holds the present data of resource %q; name the directory of the backup", result.Source, id)
	}
	entries, err := os.ReadDir(result.Source)
	if err != nil {
		return result, fmt.Errorf("the data to restore cannot be read: %w", err)
	}
	if len(entries) == 0 {
		return result, fmt.Errorf("the data to restore is empty: %s", result.Source)
	}
	result.compare(recorded, identify(ctx, restore.Podman, resource.Writers))
	return result, nil
}

// locate sets the source and returns who wrote it, as far as the backup says.
func (restore Restore) locate(result *Comparison, directory string) ([]Writer, error) {
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, fmt.Errorf("the directory of the backup cannot be read: %w", err)
	}
	set, err := readRecoverySet(filepath.Join(resolved, restore.RecoverySet))
	if errors.Is(err, os.ErrNotExist) {
		for _, path := range []string{result.Current.Path, original(result.Current.Path)} {
			if _, err := os.Lstat(filepath.Join(resolved, path)); err == nil {
				return nil, fmt.Errorf("%s is a restored backup without its description; restore %s from the backup too", directory, restore.RecoverySet)
			}
		}
		result.Source = resolved
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	result.BackupCreatedAt, result.BackupRevision = set.CreatedAt, set.System.DesiredRevision
	for _, entry := range set.Applications {
		if entry.ID != result.Resource || entry.Data == "" || entry.Consistency == "native-dump" {
			continue
		}
		verifier := restoreVerifier{resolved: resolved}
		relative, err := verifier.restoredPath(entry.Data, "data of resource "+entry.ID)
		if err != nil {
			return nil, err
		}
		result.Source, err = verifier.resolve(relative)
		return entry.Writers, err
	}
	return nil, fmt.Errorf("the backup in %s does not hold the data of resource %q", directory, result.Resource)
}

func findWriter(writers []Writer, like Writer) (found Writer) {
	for _, writer := range writers {
		if writer.Application == like.Application && writer.Container == like.Container {
			return writer
		}
	}
	return found
}

func (result *Comparison) compare(recorded, current []Writer) {
	for _, writer := range slices.Concat(current, recorded) {
		if slices.ContainsFunc(result.Writers, func(done writerMatch) bool {
			return done.Application == writer.Application && done.Container == writer.Container
		}) {
			continue
		}
		before, now := findWriter(recorded, writer), findWriter(current, writer)
		match := restorerule.SameBuild(before.Image, before.ImageID, now.Image, now.ImageID, strings.Contains(before.Image, "@"))
		if len(result.Writers) != 0 {
			match = restorerule.BothMatch(result.match, match)
		}
		result.match = match
		result.Writers = append(result.Writers, writerMatch{
			Application: writer.Application, Container: writer.Container,
			Backup: before.Image, BackupID: before.ImageID, Applied: now.Image, AppliedID: now.ImageID,
		})
	}
	result.SameVersion = result.match == restorerule.MatchSame
	result.Message = result.explain()
}

func describeImage(image, id string) string {
	switch {
	case image == "":
		return "an unknown version"
	case id == "":
		return image
	}
	return fmt.Sprintf("%s (build %.12s)", image, id)
}

func (result *Comparison) explain() string {
	var lines []string
	for _, writer := range result.Writers {
		name := writer.Application
		if writer.Container != "" {
			name += " (" + writer.Container + ")"
		}
		lines = append(lines, fmt.Sprintf("%s wrote the backup with %s and runs %s", name,
			describeImage(writer.Backup, writer.BackupID), describeImage(writer.Applied, writer.AppliedID)))
	}
	if len(lines) == 0 {
		lines = append(lines, "no application is known that writes this data")
	}
	if result.BackupRevision != result.AppliedRevision {
		lines = append(lines, fmt.Sprintf("the desired state was revision %.12s and is %.12s",
			cmp.Or(result.BackupRevision, "unknown"), cmp.Or(result.AppliedRevision, "unknown")))
	}
	verdict := "The version of the application that wrote this data is not proven"
	switch result.match {
	case restorerule.MatchSame:
		verdict = "The data belongs to the applied version of the application"
	case restorerule.MatchDiffers:
		verdict = "The data belongs to another version of the application"
	case restorerule.MatchUnproven: // the verdict above
	}
	return verdict + ": " + strings.Join(lines, "; ")
}

// Admit refuses data of another or an unknown version unless the operator
// accepts it.
func (result *Comparison) Admit(accepted bool) error {
	if restorerule.ReplaceData(result.match, accepted) {
		return nil
	}
	return fmt.Errorf("%s. Nothing was replaced. Set the application to the image of the backup first, "+
		"or repeat the command with --accept-mismatch when the applied version can read this data", result.Message)
}

// Outcome says which data an application uses after its last restore.
type Outcome struct {
	Resource  string `json:"resource"`
	StartedAt string `json:"startedAt"`
	InUse     string `json:"inUse"`
	Applied   bool   `json:"applied"`
	Previous  Place  `json:"previous"`
	Restored  Place  `json:"restored"`
	Message   string `json:"message"`
	use       restorerule.DataUse
	drop      bool
}

// Last reads what the last restore left, or nil. desired returns the path that
// the desired state names for a resource.
func (restore Restore) Last(desired func(id string) string) (*Outcome, error) {
	raw, err := statefile.Read(restore.Record, false)
	if err != nil || raw == nil {
		return nil, err
	}
	var record restoreRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, fmt.Errorf("unable to read the record of the last restore %s: %w", restore.Record, err)
	}
	if record.SchemaVersion != 1 || !record.Restored.beside(record.Previous) {
		return nil, fmt.Errorf("the record of the last restore has an unsupported content: %s", restore.Record)
	}
	applied := ""
	// Without an applied state nothing is settled, which the message says.
	if inventory, err := restore.applied(); err == nil {
		if resource, found := inventory.find(record.Resource); found {
			applied = resource.Path
		}
	}
	outcome := &Outcome{Resource: record.Resource, StartedAt: record.StartedAt, Previous: record.Previous, Restored: record.Restored}
	outcome.use, outcome.Applied, outcome.drop = restorerule.DataInUse(
		desired(record.Resource), applied, record.Previous.Path, record.Restored.Path, record.Complete)
	switch outcome.use {
	case restorerule.DataPrevious:
		outcome.InUse = "previous"
		outcome.Message = fmt.Sprintf("The last restore of %s did not take effect: the application uses the previous data in %s",
			record.Resource, record.Previous.Path)
		if record.Complete {
			outcome.Message = fmt.Sprintf("The application uses the previous data of %s in %s; the restored data stays in %s until you remove it",
				record.Resource, record.Previous.Path, record.Restored.Path)
		}
	case restorerule.DataRestored:
		outcome.InUse = "restored"
		outcome.Message = fmt.Sprintf("The application uses the restored data of %s in %s; the previous data stays in %s until you remove it",
			record.Resource, record.Restored.Path, record.Previous.Path)
	case restorerule.DataUnclear:
		outcome.InUse = "unclear"
		outcome.Message = fmt.Sprintf("The desired state of %s was changed after the last restore; %s and %s stay on the disk",
			record.Resource, record.Previous.Path, record.Restored.Path)
		return outcome, nil
	}
	if !outcome.Applied {
		outcome.Message += "; this state is not applied yet, run nas-managed-services-control reconcile"
	}
	return outcome, nil
}

// Settle finishes the last restore: it removes a copy that was never completed. It
// refuses a new restore while the running state is behind the desired one.
func (restore Restore) Settle(ctx context.Context, desired func(id string) string) (*Outcome, error) {
	outcome, err := restore.Last(desired)
	if err != nil || outcome == nil {
		return nil, err
	}
	if outcome.use != restorerule.DataUnclear && !outcome.Applied {
		return nil, errors.New(outcome.Message)
	}
	if outcome.drop {
		if err := restore.Discard(ctx, outcome.Restored); err != nil {
			return nil, fmt.Errorf("%s, but its unused copy cannot be removed: %w", outcome.Message, err)
		}
		outcome.Message += "; its unused copy was removed"
	}
	return outcome, nil
}

// beside reports whether Prepare can have made the place for the other one.
func (place Place) beside(previous Place) bool {
	own := func(name, base string) bool {
		mark, found := strings.CutPrefix(name, original(base)+copyMark)
		return found && mark != "" && !strings.ContainsAny(mark, "/.")
	}
	path, err := syspath.NewAbs(place.Path)
	return err == nil && path.String() != previous.Path && own(path.String(), previous.Path) &&
		(place.Dataset == "") == (previous.Dataset == "") &&
		(place.Dataset == "" || inputrule.Dataset(place.Dataset) && own(place.Dataset, previous.Dataset))
}

// Discard removes a copy that no state names, and the record of it.
func (restore Restore) Discard(ctx context.Context, place Place) error {
	if err := restore.remove(ctx, place); err != nil {
		return err
	}
	return statefile.Remove(restore.Record)
}

func (restore Restore) remove(ctx context.Context, place Place) error {
	ctx = context.WithoutCancel(ctx)
	if place.Dataset != "" {
		// Only snapshots can be below a dataset that Prepare made, for example from
		// a snapshot schedule.
		backend := openStorage(ctx, restore.StorageTools)
		found, err := backend.VolumePresent(place.Dataset)
		if err == nil && found {
			err = backend.DestroyVolume(place.Dataset)
		}
		if err != nil {
			return err
		}
		if err := os.Remove(place.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		parent, err := os.OpenRoot(filepath.Dir(place.Path))
		if err != nil {
			return err
		}
		defer parent.Close()
		if err := parent.RemoveAll(filepath.Base(place.Path)); err != nil {
			return err
		}
	}
	return nil
}

func (restore Restore) persist(record restoreRecord) error {
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return statefile.WritePrivate(restore.Record, append(raw, '\n'))
}

// reserve names an unused place beside the previous one and returns the settings
// of its dataset.
func (restore Restore) reserve(ctx context.Context, resource string, previous Place, now time.Time) (place Place, settings []string, err error) {
	suffix := copyMark + now.Format(copyTime)
	place.Path = original(previous.Path) + suffix
	backend := openStorage(ctx, restore.StorageTools)
	if previous.Dataset != "" {
		place.Dataset = original(previous.Dataset) + suffix
		mountpoint, err := backend.Mountpoint(previous.Dataset)
		if err != nil {
			return place, nil, err
		}
		if mountpoint != previous.Path {
			return place, nil, fmt.Errorf("dataset %s is mounted at %s, not at %s", previous.Dataset, mountpoint, previous.Path)
		}
		if settings, err = backend.VolumeSettings(previous.Dataset); err != nil {
			return place, nil, err
		}
	} else if mounted, err := isMountpoint(previous.Path); err != nil || mounted {
		return place, nil, errors.Join(err, fmt.Errorf("resource %q needs its dataset in the desired state when its path is a mount point", resource))
	}
	if !place.beside(previous) {
		return place, nil, fmt.Errorf("no safe name for a copy beside %s", previous.Path)
	}
	// A name that exists is not ours to remove.
	if _, err := os.Lstat(place.Path); !errors.Is(err, os.ErrNotExist) {
		return place, nil, errors.Join(err, fmt.Errorf("%s exists already", place.Path))
	}
	if place.Dataset != "" {
		if found, err := backend.VolumePresent(place.Dataset); err != nil || found {
			return place, nil, errors.Join(err, fmt.Errorf("dataset %s exists already", place.Dataset))
		}
	}
	return place, settings, nil
}

// Prepare copies the data to a new place and returns it after the copy is on
// the disk. A failure leaves no copy.
func (restore Restore) Prepare(ctx context.Context, comparison Comparison) (place Place, err error) {
	previous := comparison.Current
	now := time.Now().UTC()
	place, settings, err := restore.reserve(ctx, comparison.Resource, previous, now)
	if err != nil {
		return place, err
	}
	if rootedfs.Beneath(comparison.Source, place.Path) {
		return place, fmt.Errorf("the backup in %s must not hold the place of the copy, %s", comparison.Source, place.Path)
	}
	record := restoreRecord{SchemaVersion: 1, Resource: comparison.Resource, Source: comparison.Source,
		StartedAt: now.Format(time.RFC3339), Previous: previous, Restored: place}
	if err := restore.persist(record); err != nil {
		return place, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, restore.Discard(ctx, place))
		}
	}()
	if place.Dataset != "" {
		err = openStorage(ctx, restore.StorageTools).CreateVolume(place.Dataset, place.Path, settings)
	} else {
		err = os.Mkdir(place.Path, 0o700)
	}
	if err != nil {
		return place, err
	}
	if err := restore.fill(ctx, comparison.Source, place.Path); err != nil {
		return place, err
	}
	record.Complete = true
	return place, restore.persist(record)
}

func isMountpoint(path string) (bool, error) {
	var own, parent unix.Stat_t
	if err := errors.Join(unix.Lstat(path, &own), unix.Lstat(filepath.Dir(path), &parent)); err != nil {
		return false, err
	}
	return own.Dev != parent.Dev, nil
}

func (restore Restore) fill(ctx context.Context, source, path string) (err error) {
	tool, err := syspath.NewAbs(restore.Copy)
	if err != nil {
		return fmt.Errorf("the copy must use a pinned executable: %w", err)
	}
	// The descriptor keeps the copy in the new directory when its name changes.
	directory, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- the place that Prepare just made
	if err != nil {
		return err
	}
	defer statefile.CloseInto(&err, directory)
	if err := directory.Chmod(0o700); err != nil {
		return err
	}
	deadline, cancel := context.WithTimeout(ctx, backupCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(deadline, tool.String(), "--archive", "--reflink=auto", "--", source+"/.", "/proc/self/fd/3/") // #nosec G204 G702 -- pinned executable; both paths are resolved above
	cmd.ExtraFiles = []*os.File{directory}
	cmd.WaitDelay = time.Second
	// A copy that outlives this process would write into what the next run
	// removes. The signal belongs to the thread that starts the child.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var diagnostic nativetool.Output
	cmd.Stderr = &diagnostic
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the copy of the data failed: %w: %s", err, strings.TrimSpace(diagnostic.String()))
	}
	if err := unix.Syncfs(int(directory.Fd())); err != nil {
		return err
	}
	return nascommon.FsyncDirectory(filepath.Dir(path))
}
