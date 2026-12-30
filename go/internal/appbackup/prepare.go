package appbackup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

const StagingPath = "/run/nas-control/backup-staging"

type backupSnapshot struct {
	Dataset string `json:"dataset"`
	Name    string `json:"name"`
}

func (snapshot backupSnapshot) reference() (string, error) {
	if !inputrule.Dataset(snapshot.Dataset) || !backuprule.SnapshotName(snapshot.Name) {
		return "", errors.New("invalid or unowned snapshot state entry")
	}
	return snapshot.Dataset + "@" + snapshot.Name, nil
}

type stagedNativeDump struct {
	NativeDump
	Source string `json:"source"`
}

type runtimeState struct {
	SchemaVersion int                `json:"schemaVersion"`
	Snapshots     []backupSnapshot   `json:"snapshots"`
	NativeDumps   []stagedNativeDump `json:"nativeDumps"`
}

type backupPreparation struct {
	Paths       []preparedPath     `json:"paths"`
	Snapshots   []backupSnapshot   `json:"snapshots"`
	NativeDumps []stagedNativeDump `json:"nativeDumps"`
	// Failures names what is not in Paths. The rest is still backed up.
	Failures []string `json:"failures,omitempty"`
}

type Runtime struct {
	Inventory, Paths, State, Staging, StorageTools, Systemctl string
}

// Dumping a large database, copying attachments and freeing a snapshot take as
// long as the data needs. The limit only ends a command that hangs.
const backupCommandTimeout = 2 * time.Hour

type backupCommandFailure struct {
	detail string
	err    error
}

func (failure *backupCommandFailure) Error() string {
	return fmt.Sprintf("native backup command failed: %v: %s", failure.err, failure.detail)
}

func (failure *backupCommandFailure) Unwrap() error { return failure.err }

func runBackupCommand(ctx context.Context, binary string, args ...string) (string, error) {
	tool, err := syspath.NewAbs(binary)
	if err != nil {
		return "", fmt.Errorf("native backup command must use a pinned executable: %w", err)
	}
	deadline, cancel := context.WithTimeout(ctx, backupCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(deadline, tool.String(), []string(args)...) // #nosec G204 G702 -- pinned executable and fixed operands validated by the backup workflow
	cmd.WaitDelay = time.Second
	var output, diagnostic nativetool.Output
	cmd.Stdout, cmd.Stderr = &output, &diagnostic
	err = cmd.Run()
	value := strings.TrimSpace(output.String())
	if deadline.Err() != nil {
		return "", fmt.Errorf("native backup command timed out or was canceled: %w", deadline.Err())
	}
	if err != nil {
		detail := strings.TrimSpace(diagnostic.String())
		if detail == "" {
			detail = value
		}
		return "", &backupCommandFailure{detail: detail, err: err}
	}
	return value, nil
}

func (runtime Runtime) persist(state runtimeState) error {
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return statefile.WritePrivate(runtime.State, append(raw, '\n'))
}

func (runtime Runtime) readState() (runtimeState, bool, error) {
	var state runtimeState
	raw, err := statefile.Read(runtime.State, false)
	if err != nil || raw == nil {
		return state, false, err
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return state, true, err
	}
	if state.SchemaVersion != 1 || state.Snapshots == nil {
		return state, true, errors.New("V2 backup runtime state has an unsupported schema")
	}
	if state.NativeDumps == nil {
		state.NativeDumps = []stagedNativeDump{}
	}
	return state, true, nil
}

func (runtime Runtime) artifactName(path string) (string, error) {
	candidate, err := statefile.SafePath(path, "native-dump artifact path")
	if err != nil {
		return "", err
	}
	if filepath.Dir(candidate) != runtime.Staging {
		return "", fmt.Errorf("native-dump artifact path %q must be directly under staging root %s", path, runtime.Staging)
	}
	name := filepath.Base(candidate)
	if !routerule.ValidID(name) {
		return "", fmt.Errorf("invalid native-dump artifact name %q", name)
	}
	if backuprule.ReservedStagingName(name) {
		return "", fmt.Errorf("native-dump artifact name %q belongs to the appliance", name)
	}
	return name, nil
}

func (runtime Runtime) openStaging(create bool) (*os.Root, error) {
	if create {
		if err := os.MkdirAll(runtime.Staging, 0o700); err != nil {
			return nil, err
		}
	}
	if err := statefile.EnsureRealDirectory(runtime.Staging); err != nil {
		return nil, err
	}
	return os.OpenRoot(runtime.Staging)
}

func nativeDumpUnit(unit string) bool {
	return unitplan.SafeUnit(unit) && strings.HasSuffix(unit, ".service")
}

func (runtime Runtime) prepareDump(ctx context.Context, resource backupResource, state *runtimeState) (err error) {
	mapping := resource.NativeDump
	if mapping == nil {
		return fmt.Errorf("backup resource %q is missing its compiled native-dump job mapping", resource.ID)
	}
	if !nativeDumpUnit(mapping.PreparationUnit) || !routerule.ValidID(mapping.PreparationService) ||
		!routerule.ValidID(mapping.ArtifactResource) {
		return fmt.Errorf("backup resource %q has an invalid compiled native-dump job mapping", resource.ID)
	}
	name, err := runtime.artifactName(mapping.ArtifactPath)
	if err != nil {
		return err
	}
	if name != mapping.ArtifactResource && name != resource.ID {
		return fmt.Errorf("native-dump artifact path %q must be derived from %q", mapping.ArtifactPath, resource.ID)
	}
	staging, err := runtime.openStaging(true)
	if err != nil {
		return fmt.Errorf("unable to prepare backup staging root: %w", err)
	}
	defer statefile.CloseInto(&err, staging)
	if err := staging.Chmod(".", 0o700); err != nil {
		return err
	}
	info, err := staging.Lstat(name)
	if err == nil && !info.IsDir() {
		return fmt.Errorf("native-dump artifact %q must be a regular directory and must not be a symlink", mapping.ArtifactPath)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := staging.RemoveAll(name); err != nil {
		return err
	}
	if err := staging.Mkdir(name, 0o700); err != nil {
		return err
	}
	// The job writes as the user of its container. Only root passes the staging
	// directory above, so no other user of the host reaches this one.
	if err := staging.Chmod(name, 0o777); err != nil {
		return err
	}
	if dump := (stagedNativeDump{NativeDump: *mapping, Source: resource.ID}); !slices.Contains(state.NativeDumps, dump) {
		state.NativeDumps = append(state.NativeDumps, dump)
	}
	if err := runtime.persist(*state); err != nil {
		return err
	}
	if _, err := runBackupCommand(ctx, runtime.Systemctl, "restart", mapping.PreparationUnit); err != nil {
		return err
	}
	info, err = staging.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("native-dump artifact %q must be a regular directory and must not be a symlink", mapping.ArtifactPath)
	}
	children, err := fs.ReadDir(staging.FS(), name)
	if err != nil {
		return err
	}
	if len(children) == 0 {
		return fmt.Errorf("native-dump preparation job %q completed without producing data in %q", mapping.PreparationService, mapping.ArtifactPath)
	}
	return nil
}

// storage is the backend of snapshot backups and updates. Each command the
// backend runs is resolved in the pinned tool directories rather than PATH.
func (runtime Runtime) storage(ctx context.Context) storage.Backend {
	return openStorage(ctx, runtime.StorageTools)
}

func resolveStorageTool(toolPath, name string) (string, error) {
	if _, err := syspath.NewName(name); err != nil {
		return "", fmt.Errorf("storage command name %q: %w", name, err)
	}
	if toolPath == "" {
		return "", errors.New("native backup command must use pinned storage tool directories")
	}
	for dir := range strings.SplitSeq(toolPath, string(os.PathListSeparator)) {
		base, err := syspath.NewAbs(dir)
		if err != nil {
			return "", fmt.Errorf("storage tool directory %q: %w", dir, err)
		}
		candidate := filepath.Join(base.String(), name)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("storage tool %q is not in %q: %w", name, toolPath, os.ErrNotExist)
}

func openStorage(ctx context.Context, toolPath string) storage.Backend {
	return storage.Open(storage.Selected(), func(argv ...string) (storage.Result, error) {
		if len(argv) == 0 {
			return storage.Result{}, errors.New("storage backend ran an empty command")
		}
		tool, err := resolveStorageTool(toolPath, argv[0])
		if err != nil {
			return storage.Result{}, err
		}
		output, err := runBackupCommand(ctx, tool, argv[1:]...)
		var failure *backupCommandFailure
		var status *exec.ExitError
		if errors.As(err, &failure) && errors.As(err, &status) {
			return storage.Result{Code: status.ExitCode(), Stderr: failure.detail}, nil
		}
		return storage.Result{Stdout: output}, err
	})
}

func (runtime Runtime) removeDump(ctx context.Context, dump stagedNativeDump) (err error) {
	name, err := runtime.artifactName(dump.ArtifactPath)
	if err != nil {
		return err
	}
	if !nativeDumpUnit(dump.PreparationUnit) {
		return errors.New("invalid native dump state entry")
	}
	// A timed out systemctl client can leave its unit writing to the staging area.
	// systemctl exits with 5 for a unit that is not loaded, such as the job of a
	// removed application: nothing runs there.
	var status *exec.ExitError
	if _, err := runBackupCommand(ctx, runtime.Systemctl, "stop", dump.PreparationUnit); err != nil &&
		(!errors.As(err, &status) || status.ExitCode() != 5) {
		return err
	}
	staging, err := runtime.openStaging(false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer statefile.CloseInto(&err, staging)
	return staging.RemoveAll(name)
}

func (runtime Runtime) cleanObligations(ctx context.Context, state *runtimeState) ([]string, error) {
	destroyed := []string{}
	var failures []error
	for i := len(state.Snapshots) - 1; i >= 0; i-- {
		snapshot := state.Snapshots[i]
		reference, err := snapshot.reference()
		if err == nil {
			err = runtime.storage(ctx).DestroySnapshot(snapshot.Dataset, snapshot.Name)
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		destroyed = append(destroyed, reference)
		state.Snapshots = slices.Delete(state.Snapshots, i, i+1)
		if err := runtime.persist(*state); err != nil {
			failures = append(failures, err)
		}
	}
	for i := len(state.NativeDumps) - 1; i >= 0; i-- {
		dump := state.NativeDumps[i]
		if err := runtime.removeDump(ctx, dump); err != nil {
			failures = append(failures, fmt.Errorf("artifact %q: %w", dump.ArtifactPath, err))
			continue
		}
		state.NativeDumps = slices.Delete(state.NativeDumps, i, i+1)
		if err := runtime.persist(*state); err != nil {
			failures = append(failures, err)
		}
	}
	return destroyed, errors.Join(failures...)
}

func (runtime Runtime) clean(ctx context.Context) (map[string][]string, error) {
	state, present, err := runtime.readState()
	if err != nil {
		return nil, err
	}
	destroyed := []string{}
	if present {
		destroyed, err = runtime.cleanObligations(ctx, &state)
		if err != nil {
			return nil, fmt.Errorf("failed to clean V2 backup snapshot(s)/artifact(s): %w", err)
		}
		if err := statefile.Remove(runtime.State); err != nil {
			return nil, err
		}
	}
	if err := statefile.Remove(runtime.Paths); err != nil {
		return nil, err
	}
	return map[string][]string{"destroyed": destroyed}, nil
}

// sweepSnapshots destroys what a run left behind when its state was lost, for
// example with the system disk. The caller holds the lock and every snapshot of
// a run is in the state before it exists, so one that is not listed belongs to
// no run.
func (runtime Runtime) sweepSnapshots(ctx context.Context, inventory backupInventory, state runtimeState) (failures []string) {
	datasets := map[string]bool{}
	for _, resource := range inventory.Resources {
		if resource.Consistency == "snapshot" && resource.Dataset != nil && inputrule.Dataset(*resource.Dataset) {
			datasets[*resource.Dataset] = true
		}
	}
	for _, dataset := range slices.Sorted(maps.Keys(datasets)) {
		listed, err := runtime.storage(ctx).Snapshots(dataset)
		if err != nil {
			failures = append(failures, fmt.Sprintf("the old backup snapshots of %s cannot be listed: %v", dataset, err))
			continue
		}
		for _, reference := range listed {
			name, own := backuprule.OwnSnapshot(reference, dataset)
			if !own || slices.Contains(state.Snapshots, backupSnapshot{Dataset: dataset, Name: name}) {
				continue
			}
			if err := runtime.storage(ctx).DestroySnapshot(dataset, name); err != nil {
				failures = append(failures, fmt.Sprintf("an old backup snapshot remains; release its hold or remove its clone: %v", err))
			}
		}
	}
	return failures
}

func (runtime Runtime) snapshotPath(ctx context.Context, resource backupResource, state *runtimeState, snapshotPaths map[string]string) (string, error) {
	if resource.Dataset == nil || !inputrule.Dataset(*resource.Dataset) {
		return "", fmt.Errorf("backup resource %q requires a valid dataset for snapshot consistency", resource.ID)
	}
	dataset := *resource.Dataset
	mountpoint, err := runtime.storage(ctx).Mountpoint(dataset)
	if err != nil {
		return "", err
	}
	if mountpoint != resource.Path {
		return "", fmt.Errorf("backup resource %q path %q does not match dataset %q mountpoint %q", resource.ID, resource.Path, dataset, mountpoint)
	}
	if cached := snapshotPaths[dataset]; cached != "" {
		return cached, nil
	}
	name := fmt.Sprintf("nas-v2-restic-%d-%d", time.Now().UnixNano(), os.Getpid())
	snapshot := backupSnapshot{Dataset: dataset, Name: name}
	state.Snapshots = append(state.Snapshots, snapshot)
	if err := runtime.persist(*state); err != nil {
		return "", err
	}
	backend := runtime.storage(ctx)
	if err := backend.CreateSnapshot(dataset, name); err != nil {
		return "", err
	}
	path := backend.SnapshotPath(resource.Path, name)
	snapshotPaths[dataset] = path
	return path, nil
}

func (runtime Runtime) preparePath(ctx context.Context, resource backupResource, state *runtimeState, snapshotPaths map[string]string) (string, error) {
	if !routerule.ValidID(resource.ID) {
		return "", errors.New("compiled V2 backup inventory contains an invalid resource id")
	}
	if _, err := statefile.SafePath(resource.Path, fmt.Sprintf("backup resource %q path", resource.ID)); err != nil {
		return "", err
	}
	switch resource.Consistency {
	case "filesystem", "none":
		return resource.Path, nil
	case "native-dump":
		if err := runtime.prepareDump(ctx, resource, state); err != nil {
			return "", err
		}
		return resource.NativeDump.ArtifactPath, nil
	case "snapshot":
		return runtime.snapshotPath(ctx, resource, state, snapshotPaths)
	default:
		return "", fmt.Errorf("unsupported consistency %q", resource.Consistency)
	}
}

// missedMounts lists the file systems below path that no application names. The
// snapshot of a dataset holds an empty directory in their place. Below another
// named storage, that storage decides.
func missedMounts(path string, inventory backupInventory, mounts []backupstatus.Mount) []string {
	named := map[string]bool{}
	for _, resource := range inventory.Resources {
		named[original(resource.Path)] = true
	}
	for _, excluded := range inventory.Excluded {
		named[original(excluded)] = true
	}
	missed := []string{}
	for _, mount := range mounts {
		// ZFS and Btrfs expose snapshots below the mountpoint when read.
		if !rootedfs.Beneath(path, mount.Point) ||
			rootedfs.Beneath(filepath.Join(path, ".zfs"), mount.Point) ||
			rootedfs.Beneath(filepath.Join(path, ".snapshots"), mount.Point) {
			continue
		}
		above := mount.Point
		// A restore leaves another copy of the same storage beside the one in use.
		for above != path && !named[original(above)] {
			above = filepath.Dir(above)
		}
		if above == path && mount.Point != path {
			missed = append(missed, mount.Point)
		}
	}
	return missed
}

// subvolumes lists the Btrfs subvolumes below a resource like mounts. A snapshot
// leaves them out in the same way, but the mount table does not have them.
func (runtime Runtime) subvolumes(ctx context.Context, resource backupResource) ([]backupstatus.Mount, error) {
	backend := runtime.storage(ctx)
	if backend.Filesystem() != storageplanrule.MountFilesystem(storageplanrule.Btrfs) {
		return nil, nil
	}
	children, err := backend.Children(*resource.Dataset)
	below := make([]backupstatus.Mount, 0, len(children))
	for _, child := range children {
		point := filepath.Join(resource.Path, strings.TrimPrefix(child, *resource.Dataset+"/"))
		below = append(below, backupstatus.Mount{Point: point, Filesystem: backend.Filesystem()})
	}
	return below, err
}

func (runtime Runtime) prepareResources(ctx context.Context, inventory backupInventory, state *runtimeState) (backupPreparation, error) {
	var result backupPreparation
	snapshotPaths := map[string]string{}
	paths := []preparedPath{}
	mounts := backupstatus.ReadMountinfo(backupstatus.DefaultMountinfoPath)
	if len(mounts) == 0 {
		result.Failures = append(result.Failures, "the mount table cannot be read, so nothing shows whether the snapshots are complete")
	}
	for _, resource := range inventory.Resources {
		path, err := runtime.preparePath(ctx, resource, state, snapshotPaths)
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if err != nil {
			result.Failures = append(result.Failures, fmt.Sprintf("backup resource %q: %v", resource.ID, err))
			continue
		}
		prepared := preparedPath{Source: path, Target: path}
		if resource.Consistency == "snapshot" {
			prepared.Target = resource.Path
			below, err := runtime.subvolumes(ctx, resource)
			if err != nil {
				result.Failures = append(result.Failures, fmt.Sprintf("backup resource %q: nothing shows whether its snapshot is complete: %v", resource.ID, err))
			}
			for _, point := range missedMounts(resource.Path, inventory, slices.Concat(mounts, below)) {
				result.Failures = append(result.Failures, fmt.Sprintf("backup resource %q: the file system at %s is not in its snapshot; declare it as storage of its own, or move it", resource.ID, point))
			}
		}
		if !slices.Contains(paths, prepared) {
			paths = append(paths, prepared)
		}
	}
	slices.SortFunc(paths, func(a, b preparedPath) int { return strings.Compare(a.Target, b.Target) })
	list, err := json.Marshal(paths)
	if err != nil {
		return result, err
	}
	if err := statefile.Write(runtime.Paths, list, 0o640); err != nil {
		return result, err
	}
	if err := runtime.persist(*state); err != nil {
		return result, err
	}
	result.Paths, result.Snapshots, result.NativeDumps = paths, state.Snapshots, state.NativeDumps
	return result, nil
}

func (runtime Runtime) prepare(ctx context.Context) (backupPreparation, error) {
	inventory, err := loadInventory(runtime.Inventory)
	unknown := errors.Is(err, fs.ErrNotExist)
	if err != nil && !unknown {
		return backupPreparation{}, err
	}
	// What an earlier run could not clean up stays listed for the next cleanup.
	state, present, err := runtime.readState()
	if err != nil {
		return backupPreparation{}, err
	}
	if !present {
		state = runtimeState{SchemaVersion: 1, Snapshots: []backupSnapshot{}, NativeDumps: []stagedNativeDump{}}
	}
	swept := runtime.sweepSnapshots(ctx, inventory, state)
	result, err := runtime.prepareResources(ctx, inventory, &state)
	if err == nil {
		result.Failures = append(result.Failures, swept...)
		if unknown {
			result.Failures = append(result.Failures, "the application data is unknown: Managed Services did not apply since the start")
		}
		return result, nil
	}

	_, cleanup := runtime.cleanObligations(context.WithoutCancel(ctx), &state)
	cleanup = errors.Join(cleanup, statefile.Remove(runtime.Paths))
	if cleanup != nil {
		return result, fmt.Errorf("backup preparation failed (%w); failed to clean snapshot(s)/artifact(s): %w", err, cleanup)
	}
	return result, errors.Join(err, statefile.Remove(runtime.State))
}

func (runtime Runtime) Run(ctx context.Context, command string, stdout io.Writer) (err error) {
	lock, err := desiredstate.Lock(runtime.State, -1)
	if err != nil {
		return err
	}
	defer statefile.CloseInto(&err, lock)
	if command != "backup-prepare" {
		result, err := runtime.clean(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(result)
	}
	result, err := runtime.prepare(ctx)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		return err
	}
	if len(result.Failures) != 0 {
		return fmt.Errorf("the prepared list is incomplete: %s", strings.Join(result.Failures, "; "))
	}
	return nil
}
