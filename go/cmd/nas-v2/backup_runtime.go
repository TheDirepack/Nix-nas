package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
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
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

const backupStagingPath = "/run/nas-control/backup-staging"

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
	nativeDump
	Source string `json:"source"`
}

type backupRuntimeState struct {
	SchemaVersion int                `json:"schemaVersion"`
	Snapshots     []backupSnapshot   `json:"snapshots"`
	NativeDumps   []stagedNativeDump `json:"nativeDumps"`
}

type backupPreparation struct {
	Paths       []string           `json:"paths"`
	Snapshots   []backupSnapshot   `json:"snapshots"`
	NativeDumps []stagedNativeDump `json:"nativeDumps"`
	// Failures names what is not in Paths. The rest is still backed up.
	Failures []string `json:"failures,omitempty"`
}

type backupRuntime struct {
	inventory, paths, state, staging, zfs, systemctl string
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

func (runtime backupRuntime) persist(state backupRuntimeState) error {
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return statefile.WritePrivate(runtime.state, append(raw, '\n'))
}

func (runtime backupRuntime) readState() (backupRuntimeState, bool, error) {
	var state backupRuntimeState
	raw, err := statefile.Read(runtime.state, false)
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

func (runtime backupRuntime) artifactName(path string) (string, error) {
	candidate, err := backupPath(path, "native-dump artifact path")
	if err != nil {
		return "", err
	}
	if filepath.Dir(candidate) != runtime.staging {
		return "", fmt.Errorf("native-dump artifact path %q must be directly under staging root %s", path, runtime.staging)
	}
	name := filepath.Base(candidate)
	if !routerule.ValidID(name) {
		return "", fmt.Errorf("invalid native-dump artifact name %q", name)
	}
	return name, nil
}

func (runtime backupRuntime) openStaging(create bool) (*os.Root, error) {
	if create {
		if err := os.MkdirAll(runtime.staging, 0o700); err != nil {
			return nil, err
		}
	}
	if err := statefile.EnsureRealDirectory(runtime.staging); err != nil {
		return nil, err
	}
	return os.OpenRoot(runtime.staging)
}

func nativeDumpUnit(unit string) bool {
	return unitplan.SafeUnit(unit) && strings.HasSuffix(unit, ".service")
}

func (runtime backupRuntime) prepareDump(ctx context.Context, resource backupResource, state *backupRuntimeState) (err error) {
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
	if dump := (stagedNativeDump{nativeDump: *mapping, Source: resource.ID}); !slices.Contains(state.NativeDumps, dump) {
		state.NativeDumps = append(state.NativeDumps, dump)
	}
	if err := runtime.persist(*state); err != nil {
		return err
	}
	if _, err := runBackupCommand(ctx, runtime.systemctl, "restart", mapping.PreparationUnit); err != nil {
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

func (runtime backupRuntime) destroySnapshot(ctx context.Context, reference string) error {
	_, err := runBackupCommand(ctx, runtime.zfs, "destroy", reference)
	if err == nil {
		return nil
	}
	_, probe := runBackupCommand(ctx, runtime.zfs, "list", reference)
	if probe == nil {
		return fmt.Errorf("%s: %w", reference, err)
	}
	var failure *backupCommandFailure
	var status *exec.ExitError
	if errors.As(probe, &failure) && errors.As(probe, &status) {
		detail := strings.ToLower(failure.detail)
		for _, absent := range []string{"does not exist", "no such", "not found", "no dataset"} {
			if strings.Contains(detail, absent) {
				return nil
			}
		}
	}
	return fmt.Errorf("%s: %w; absence probe failed: %w", reference, err, probe)
}

func (runtime backupRuntime) removeDump(ctx context.Context, dump stagedNativeDump) (err error) {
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
	if _, err := runBackupCommand(ctx, runtime.systemctl, "stop", dump.PreparationUnit); err != nil &&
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

func (runtime backupRuntime) cleanObligations(ctx context.Context, state *backupRuntimeState) ([]string, error) {
	destroyed := []string{}
	var failures []error
	for i := len(state.Snapshots) - 1; i >= 0; i-- {
		reference, err := state.Snapshots[i].reference()
		if err == nil {
			err = runtime.destroySnapshot(ctx, reference)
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

func (runtime backupRuntime) clean(ctx context.Context) (map[string][]string, error) {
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
		if err := statefile.Remove(runtime.state); err != nil {
			return nil, err
		}
	}
	if err := statefile.Remove(runtime.paths); err != nil {
		return nil, err
	}
	return map[string][]string{"destroyed": destroyed}, nil
}

// sweepSnapshots destroys what a run left behind when its state was lost, for
// example with the system disk. The caller holds the lock and every snapshot of
// a run is in the state before it exists, so one that is not listed belongs to
// no run. zfs destroy without a flag refuses a snapshot with a hold or a clone.
func (runtime backupRuntime) sweepSnapshots(ctx context.Context, inventory backupInventory, state backupRuntimeState) (failures []string) {
	datasets := map[string]bool{}
	for _, resource := range inventory.Resources {
		if resource.Consistency == "zfs-snapshot" && resource.Dataset != nil && inputrule.Dataset(*resource.Dataset) {
			datasets[*resource.Dataset] = true
		}
	}
	for _, dataset := range slices.Sorted(maps.Keys(datasets)) {
		listed, err := runBackupCommand(ctx, runtime.zfs, "list", "-H", "-o", "name", "-t", "snapshot", "-d", "1", dataset)
		if err != nil {
			failures = append(failures, fmt.Sprintf("the old backup snapshots of %s cannot be listed: %v", dataset, err))
			continue
		}
		for reference := range strings.Lines(listed) {
			name, own := backuprule.OwnSnapshot(strings.TrimSuffix(reference, "\n"), dataset)
			if !own || slices.Contains(state.Snapshots, backupSnapshot{Dataset: dataset, Name: name}) {
				continue
			}
			if err := runtime.destroySnapshot(ctx, dataset+"@"+name); err != nil {
				failures = append(failures, fmt.Sprintf("an old backup snapshot remains; release its hold or remove its clone: %v", err))
			}
		}
	}
	return failures
}

func (runtime backupRuntime) snapshotPath(ctx context.Context, resource backupResource, state *backupRuntimeState, snapshotPaths map[string]string) (string, error) {
	if resource.Dataset == nil || !inputrule.Dataset(*resource.Dataset) {
		return "", fmt.Errorf("backup resource %q requires a valid dataset for zfs-snapshot consistency", resource.ID)
	}
	dataset := *resource.Dataset
	mountpoint, err := runBackupCommand(ctx, runtime.zfs, "get", "-H", "-o", "value", "mountpoint", dataset)
	if err != nil {
		return "", err
	}
	if mountpoint != resource.Path {
		return "", fmt.Errorf("backup resource %q path %q does not match ZFS dataset %q mountpoint %q", resource.ID, resource.Path, dataset, mountpoint)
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
	if _, err := runBackupCommand(ctx, runtime.zfs, "snapshot", dataset+"@"+name); err != nil {
		return "", err
	}
	path := filepath.Join(resource.Path, ".zfs", "snapshot", name)
	snapshotPaths[dataset] = path
	return path, nil
}

func (runtime backupRuntime) preparePath(ctx context.Context, resource backupResource, state *backupRuntimeState, snapshotPaths map[string]string) (string, error) {
	if !routerule.ValidID(resource.ID) {
		return "", errors.New("compiled V2 backup inventory contains an invalid resource id")
	}
	if _, err := backupPath(resource.Path, fmt.Sprintf("backup resource %q path", resource.ID)); err != nil {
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
	case "zfs-snapshot":
		return runtime.snapshotPath(ctx, resource, state, snapshotPaths)
	default:
		return "", fmt.Errorf("unsupported consistency %q", resource.Consistency)
	}
}

func (runtime backupRuntime) prepareResources(ctx context.Context, inventory backupInventory, state *backupRuntimeState) (backupPreparation, error) {
	var result backupPreparation
	snapshotPaths := map[string]string{}
	uniquePaths := map[string]bool{}
	for _, resource := range inventory.Resources {
		path, err := runtime.preparePath(ctx, resource, state, snapshotPaths)
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		if err != nil {
			result.Failures = append(result.Failures, fmt.Sprintf("backup resource %q: %v", resource.ID, err))
			continue
		}
		uniquePaths[path] = true
	}
	paths := slices.Sorted(maps.Keys(uniquePaths))
	var list string
	if len(paths) == 0 {
		paths = []string{}
	} else {
		list = strings.Join(paths, "\n") + "\n"
	}
	if err := statefile.Write(runtime.paths, []byte(list), 0o640); err != nil {
		return result, err
	}
	if err := runtime.persist(*state); err != nil {
		return result, err
	}
	result.Paths, result.Snapshots, result.NativeDumps = paths, state.Snapshots, state.NativeDumps
	return result, nil
}

func (runtime backupRuntime) prepare(ctx context.Context) (backupPreparation, error) {
	inventory, err := loadBackupInventory(runtime.inventory)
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
		state = backupRuntimeState{SchemaVersion: 1, Snapshots: []backupSnapshot{}, NativeDumps: []stagedNativeDump{}}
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
	cleanup = errors.Join(cleanup, statefile.Remove(runtime.paths))
	if cleanup != nil {
		return result, fmt.Errorf("backup preparation failed (%w); failed to clean snapshot(s)/artifact(s): %w", err, cleanup)
	}
	return result, errors.Join(err, statefile.Remove(runtime.state))
}

func runBackupRuntime(ctx context.Context, command string, argv []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var runtime backupRuntime
	flags.StringVar(&runtime.inventory, "inventory", "/run/nas-control/backup-resources.json", "compiled backup inventory")
	flags.StringVar(&runtime.paths, "paths", "/run/nas-control/restic-v2-runtime-paths", "prepared Restic list")
	flags.StringVar(&runtime.state, "state", "/var/lib/nas-backup/runtime-state.json", "pending backup operations")
	flags.StringVar(&runtime.staging, "staging-root", backupStagingPath, "native-dump staging directory")
	flags.StringVar(&runtime.zfs, "zfs", "", "pinned ZFS executable")
	flags.StringVar(&runtime.systemctl, "systemctl", "", "pinned systemctl executable")
	if err := flags.Parse(argv); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, value := range []*string{&runtime.inventory, &runtime.paths, &runtime.state, &runtime.staging} {
		safe, err := backupPath(*value, "backup runtime path")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		*value = safe
	}
	err := os.MkdirAll(filepath.Dir(runtime.state), 0o700)
	if err == nil {
		err = runtime.withLock(ctx, command, stdout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2-backup-runtime: %v\n", err)
		return 2
	}
	return 0
}

func (runtime backupRuntime) withLock(ctx context.Context, command string, stdout io.Writer) (err error) {
	lock, err := desiredstate.Lock(runtime.state, -1)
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
