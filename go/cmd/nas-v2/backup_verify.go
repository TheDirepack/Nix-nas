package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type restoredResourceChecks struct {
	SQLite           int `json:"sqlite"`
	PostgreSQLCustom int `json:"postgresqlCustom"`
}

type restoredResource struct {
	ID          string                 `json:"id"`
	Consistency string                 `json:"consistency"`
	Sources     []string               `json:"sources"`
	Files       int                    `json:"files"`
	Checks      restoredResourceChecks `json:"checks"`
}

type restoreVerification struct {
	SchemaVersion int                `json:"schemaVersion"`
	Resources     []restoredResource `json:"resources"`
	// Notes are differences that a running system explains.
	Notes []string `json:"notes,omitempty"`
}

func loadBackupInventory(path string) (backupInventory, error) {
	var inventory backupInventory
	// The installed compatibility path is a symlink into an immutable generation.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return inventory, fmt.Errorf("unable to resolve compiled backup inventory %s: %w", path, err)
	}
	raw, err := statefile.Read(resolved, true)
	if err != nil {
		return inventory, fmt.Errorf("unable to read compiled backup inventory %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &inventory); err != nil {
		return inventory, fmt.Errorf("unable to read compiled backup inventory %s: %w", path, err)
	}
	if inventory.SchemaVersion != 1 || inventory.Resources == nil {
		return inventory, errors.New("compiled V2 backup inventory has an unsupported schema")
	}
	return inventory, nil
}

type backupRestoreVerifier struct {
	root              *os.Root
	resolved          string
	sqlite, pgRestore string
}

func (verifier backupRestoreVerifier) restoredPath(source, label string) (string, error) {
	path, err := backupPath(source, label)
	if err != nil {
		return "", err
	}
	relative := strings.TrimPrefix(path, "/")
	if relative == "" {
		relative = "."
	}
	_, err = verifier.resolve(relative)
	return relative, err
}

func (verifier backupRestoreVerifier) resolve(relative string) (string, error) {
	candidate := filepath.Join(verifier.resolved, relative)
	resolved, err := appspec.ResolveExisting(candidate)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("restored source %s is missing: %w", candidate, err)
	}
	if err != nil {
		return "", err
	}
	if !rootedfs.Beneath(verifier.resolved, resolved) {
		return "", fmt.Errorf("restored source %s escapes verification root %s", candidate, verifier.resolved)
	}
	return resolved, nil
}

func (verifier backupRestoreVerifier) candidates(resource backupResource) ([]string, error) {
	switch resource.Consistency {
	case "native-dump":
		if resource.NativeDump == nil {
			return nil, fmt.Errorf("native-dump resource %q artifactPath is missing", resource.ID)
		}
		path, err := verifier.restoredPath(resource.NativeDump.ArtifactPath, fmt.Sprintf("native-dump resource %q artifactPath", resource.ID))
		return []string{path}, err
	case "filesystem", "none", "zfs-snapshot":
		path, err := verifier.restoredPath(resource.Path, fmt.Sprintf("backup resource %q path", resource.ID))
		if err != nil {
			return nil, err
		}
		if resource.Consistency != "zfs-snapshot" {
			return []string{path}, nil
		}
		return verifier.nonemptySnapshots(path, resource.ID)
	default:
		return nil, fmt.Errorf("backup resource %q has unsupported consistency %q", resource.ID, resource.Consistency)
	}
}

func (verifier backupRestoreVerifier) nonemptySnapshots(path, id string) ([]string, error) {
	snapshotRoot := filepath.Join(path, ".zfs", "snapshot")
	info, err := verifier.root.Lstat(snapshotRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("unable to inspect restored ZFS snapshot tree for %q: %w", id, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("restored ZFS snapshot root for %q must not be a symlink", id)
	}
	entries, err := fs.ReadDir(verifier.root.FS(), snapshotRoot)
	if err != nil {
		return nil, fmt.Errorf("unable to inspect restored ZFS snapshot tree for %q: %w", id, err)
	}
	var candidates []string
	for _, entry := range entries {
		if !entry.IsDir() || !backuprule.SnapshotName(entry.Name()) {
			continue
		}
		candidate := filepath.Join(snapshotRoot, entry.Name())
		children, err := fs.ReadDir(verifier.root.FS(), candidate)
		if err != nil {
			return nil, fmt.Errorf("unable to inspect restored ZFS snapshot %s for %q: %w", candidate, id, err)
		}
		if len(children) != 0 {
			candidates = append(candidates, candidate)
		}
	}
	return candidates, nil
}

func (verifier backupRestoreVerifier) dumpFiles(path string) ([]string, bool, error) {
	info, err := verifier.root.Lstat(path)
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("native-dump artifact must not be a symlink: %s", path)
	}
	var files []string
	nonempty := false
	err = fs.WalkDir(verifier.root.FS(), path, func(relative string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("native-dump artifact contains a symlink: %s", relative)
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		nonempty = nonempty || info.Size() != 0
		files = append(files, relative)
		return nil
	})
	return files, nonempty, err
}

const sqliteHeader = "SQLite format 3\x00"

func (verifier backupRestoreVerifier) header(path string) (raw []byte, err error) {
	file, err := verifier.root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer statefile.CloseInto(&err, file)
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("restored artifact is not a regular file: %s", path)
	}
	header := make([]byte, len(sqliteHeader))
	n, err := io.ReadFull(file, header)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	return header[:n], err
}

func verifyBackupTool(ctx context.Context, binary, description, path string, exact string, argv ...string) error {
	tool, err := syspath.NewAbs(binary)
	if err != nil {
		return fmt.Errorf("%s verification requires a pinned executable: %w", description, err)
	}
	deadline, cancel := context.WithTimeout(ctx, backupCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(deadline, tool.String(), []string(argv)...) // #nosec G204 G702 -- pinned verifier, fixed options, and a confined restore path
	cmd.WaitDelay = time.Second
	var stdout, stderr nativetool.Output
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if deadline.Err() != nil {
		return fmt.Errorf("%s verification timed out or was canceled for %s: %w", description, path, deadline.Err())
	}
	output := strings.TrimSpace(stdout.String())
	if err == nil && (exact == "" || output == exact) {
		return nil
	}
	detail := strings.TrimSpace(stderr.String())
	if detail == "" {
		detail = output
	}
	if err != nil {
		return fmt.Errorf("%s verification failed for %s: %w: %s", description, path, err, detail)
	}
	return fmt.Errorf("%s verification failed for %s: %s", description, path, detail)
}

func (verifier backupRestoreVerifier) checkNativeDump(ctx context.Context, path string, checks *restoredResourceChecks) error {
	header, err := verifier.header(path)
	if err != nil {
		return fmt.Errorf("unable to inspect restored file %s: %w", path, err)
	}
	switch {
	case bytes.Equal(header, []byte(sqliteHeader)):
		resolved, err := verifier.resolve(path)
		if err != nil {
			return err
		}
		// The user-supplied restore contains database bytes and may contain SQLite's sidecars.
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			info, err := verifier.root.Lstat(path + suffix)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("SQLite integrity verification rejected an unsafe sidecar for %s", path)
			}
		}
		if err := verifyBackupTool(ctx, verifier.sqlite, "SQLite integrity", resolved, "ok",
			"-init", "/dev/null", "-batch", "-bail", "-readonly", "-noheader", "-list", resolved, "PRAGMA integrity_check;"); err != nil {
			return err
		}
		checks.SQLite++
	case bytes.HasPrefix(header, []byte("PGDMP")):
		resolved, err := verifier.resolve(path)
		if err != nil {
			return err
		}
		if err := verifyBackupTool(ctx, verifier.pgRestore, "PostgreSQL custom dump", resolved, "", "--file=/dev/null", resolved); err != nil {
			return err
		}
		checks.PostgreSQLCustom++
	}
	return nil
}

func (verifier backupRestoreVerifier) verifyResource(ctx context.Context, resource backupResource) (restoredResource, error) {
	result := restoredResource{ID: resource.ID, Consistency: resource.Consistency, Sources: []string{}}
	if resource.ID == "" || resource.Consistency == "" {
		return result, errors.New("compiled V2 backup inventory contains an invalid resource")
	}
	candidates, err := verifier.candidates(resource)
	if err != nil {
		return result, err
	}
	if len(candidates) == 0 {
		return result, fmt.Errorf("restored backup resource %q is missing", resource.ID)
	}
	for _, path := range candidates {
		if _, err := verifier.root.Stat(path); err != nil {
			return result, fmt.Errorf("restored backup resource %q is missing at %s: %w", resource.ID, path, err)
		}
		result.Sources = append(result.Sources, filepath.Join(verifier.root.Name(), path))
		if resource.Consistency != "native-dump" {
			continue
		}
		files, nonempty, err := verifier.dumpFiles(path)
		if err != nil {
			return result, err
		}
		if !nonempty {
			return result, fmt.Errorf("native-dump resource %q restored no non-empty artifact files", resource.ID)
		}
		result.Files += len(files)
		for _, file := range files {
			if err := verifier.checkNativeDump(ctx, file, &result.Checks); err != nil {
				return result, err
			}
		}
	}
	return result, nil
}

func verifyBackup(ctx context.Context, inventoryPath, restoreRoot, sqlite, pgRestore, recoverySet string, dumps []string) (result restoreVerification, err error) {
	inventory, err := loadBackupInventory(inventoryPath)
	if err != nil {
		return result, err
	}
	resources := inventory.Resources
	for _, path := range dumps {
		resources = append(resources, backupResource{ID: filepath.Base(path), Consistency: "native-dump", NativeDump: &nativeDump{ArtifactPath: path}})
	}
	root, err := os.OpenRoot(restoreRoot)
	if err != nil {
		return result, fmt.Errorf("restore root does not exist or is not a directory: %s: %w", restoreRoot, err)
	}
	defer statefile.CloseInto(&err, root)
	resolved, err := filepath.EvalSymlinks(restoreRoot)
	if err != nil {
		return result, err
	}
	verifier := backupRestoreVerifier{root: root, resolved: resolved, sqlite: sqlite, pgRestore: pgRestore}
	result = restoreVerification{SchemaVersion: 1, Resources: []restoredResource{}}
	// First, because a check that opens a database can leave files beside it.
	if recoverySet != "" {
		if result.Notes, err = verifier.verifyRecoverySet(recoverySet); err != nil {
			return result, err
		}
	}
	for _, resource := range resources {
		entry, err := verifier.verifyResource(ctx, resource)
		if err != nil {
			return result, err
		}
		result.Resources = append(result.Resources, entry)
	}
	return result, nil
}

func runBackupVerify(ctx context.Context, argv []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("backup-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inventory := flags.String("inventory", "/run/nas-control/backup-resources.json", "compiled backup inventory")
	root := flags.String("restore-root", "", "restore directory")
	sqlite := flags.String("sqlite", "", "pinned sqlite3 executable")
	postgres := flags.String("pg-restore", "", "pinned pg_restore executable")
	recoverySet := flags.String("recovery-set", "", "restored recovery set to compare with the restored files")
	var dumps []string
	flags.Func("dump", "directory with database copies of the appliance (repeatable)", func(value string) error {
		path, err := backupPath(value, "dump directory")
		dumps = append(dumps, path)
		return err
	})
	if err := flags.Parse(argv); err != nil || flags.NArg() != 0 {
		return 2
	}
	for _, location := range []*string{root, inventory} {
		path, err := backupPath(*location, "backup inventory and restore root")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		*location = path
	}
	result, err := verifyBackup(ctx, *inventory, *root, *sqlite, *postgres, *recoverySet, dumps)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2-backup-verify: %v\n", err)
		return 2
	}
	return 0
}
