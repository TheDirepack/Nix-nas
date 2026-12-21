package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type backupPolicy struct {
	Enabled     bool
	Consistency string
}

type backupStorageResource struct {
	Path, Scope         string
	StateClass, Dataset *string
	Backup              *backupPolicy
}

type backupAttachment struct{ Resource, Access string }

type backupEffective struct {
	artifactRelocations map[string]nativeDump
	stagingRoot         string
	SchemaVersion       int
	StorageResources    map[string]backupStorageResource
	Services            map[string]struct {
		Enabled, Managed *bool
		Workload         struct{ Kind string }
		Storage          []backupAttachment
	}
	Derived struct {
		BackupResources []string
		Runtime         map[string]struct{ OwnerUnit string }
	}
}

type nativeDump struct {
	PreparationService string `json:"preparationService"`
	PreparationUnit    string `json:"preparationUnit"`
	ArtifactResource   string `json:"artifactResource"`
	ArtifactPath       string `json:"artifactPath"`
}

type backupResource struct {
	ID           string      `json:"id"`
	Path         string      `json:"path"`
	Dataset      *string     `json:"dataset"`
	Scope        string      `json:"scope"`
	StateClass   *string     `json:"stateClass"`
	Consistency  string      `json:"consistency"`
	ResticSource *string     `json:"resticSource"`
	NativeDump   *nativeDump `json:"nativeDump,omitempty"`
}

type backupInventory struct {
	SchemaVersion int              `json:"schemaVersion"`
	Resources     []backupResource `json:"resources"`
}

type backupProjection struct {
	Inventory backupInventory `json:"inventory"`
	Paths     string          `json:"paths"`
}

func backupPath(value, label string) (string, error) {
	path, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s is not a safe absolute path", label)
	}
	return path.String(), nil
}

func (state backupEffective) resolveNativeDump(sourceID string) (*nativeDump, error) {
	if state.Services == nil || state.StorageResources == nil {
		return nil, errors.New("compiled effective state is missing services or storageResources")
	}
	source, found := state.StorageResources[sourceID]
	if !found {
		return nil, fmt.Errorf("native-dump source resource %q is missing", sourceID)
	}
	if source.Backup == nil || !source.Backup.Enabled || source.Backup.Consistency != "native-dump" {
		return nil, fmt.Errorf("storage resource %q is not an enabled native-dump source", sourceID)
	}
	if source.StateClass == nil || *source.StateClass != "authoritative" {
		return nil, fmt.Errorf("native-dump source resource %q must be authoritative", sourceID)
	}
	sourcePath, err := backupPath(source.Path, fmt.Sprintf("native-dump source %q path", sourceID))
	if err != nil {
		return nil, err
	}
	type preparation struct{ service, artifact string }
	var candidates []preparation
	var malformed []string
	var serviceIDs []string
	for id := range state.Services {
		serviceIDs = append( /*@ perm(1/2), @*/ serviceIDs, id)
	}
	slices.Sort(serviceIDs)
	for _, id := range serviceIDs {
		service := state.Services[id]
		if !networkEnabled(service.Managed) || !networkEnabled(service.Enabled) {
			continue
		}
		var readsSource bool
		artifacts := map[string]bool{}
		for _, attachment := range service.Storage {
			if attachment.Resource == sourceID && cmp.Or(attachment.Access, "read") == "read" {
				readsSource = true
			}
			if attachment.Access == "write" {
				target := state.StorageResources[attachment.Resource]
				if target.StateClass != nil && *target.StateClass == "derived" {
					artifacts[attachment.Resource] = true
				}
			}
		}
		if !readsSource {
			continue
		}
		if service.Workload.Kind != "job" {
			malformed = append( /*@ perm(1/2), @*/ malformed, id+": a service reading the native-dump source is not a job")
			continue
		}
		if len(artifacts) != 1 {
			malformed = append( /*@ perm(1/2), @*/ malformed, fmt.Sprintf("%s: expected exactly one writable derived artifact resource, found %d", id, len(artifacts)))
			continue
		}
		for artifactID := range artifacts {
			candidates = append( /*@ perm(1/2), @*/ candidates, preparation{id, artifactID})
		}
	}
	if len(candidates) != 1 {
		var detail string
		if len(malformed) != 0 {
			detail = " (" + strings.Join(malformed, "; ") + ")"
		}
		return nil, fmt.Errorf("native-dump source %q requires exactly one enabled managed preparation job; found %d%s", sourceID, len(candidates), detail)
	}
	prep := candidates[0]
	artifact := state.StorageResources[prep.artifact]
	if cmp.Or(artifact.Scope, "system") != "system" {
		return nil, fmt.Errorf("native-dump artifact resource %q must use system scope so Restic has one deterministic path", prep.artifact)
	}
	if artifact.Backup != nil && artifact.Backup.Enabled {
		return nil, fmt.Errorf("native-dump artifact resource %q must not be independently backup-enabled", prep.artifact)
	}
	artifactPath, err := backupPath(artifact.Path, fmt.Sprintf("native-dump artifact %q path", prep.artifact))
	if err != nil {
		return nil, err
	}
	if artifactPath == sourcePath {
		return nil, errors.New("native-dump artifact path must differ from its authoritative source path")
	}
	owner := state.Derived.Runtime[prep.service].OwnerUnit
	if !safeReconcileUnit(owner) || !strings.HasSuffix(owner, ".service") {
		return nil, fmt.Errorf("native-dump preparation job %q is missing a concrete systemd owner unit", prep.service)
	}
	dump := nativeDump{PreparationService: prep.service, PreparationUnit: owner, ArtifactResource: prep.artifact, ArtifactPath: artifactPath}
	if legacy, ok := state.artifactRelocations[sourceID]; ok && legacy == dump {
		dump.ArtifactPath, err = backupPath(filepath.Join(state.stagingRoot, sourceID), "relocated native-dump artifact path")
		if err != nil {
			return nil, err
		}
	}
	return &dump, nil
}

func projectBackup(state backupEffective) (backupProjection, error) {
	var projection backupProjection
	if state.SchemaVersion != 3 {
		return projection, errors.New("compiled effective state must use schema version 3")
	}
	if state.StorageResources == nil || state.Derived.BackupResources == nil {
		return projection, errors.New("compiled effective state is missing backup resource metadata")
	}
	inventory := backupInventory{SchemaVersion: 1, Resources: []backupResource{}}
	var paths []string
	seenPaths, seenDatasets, seenResticSources := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, id := range state.Derived.BackupResources {
		if !v2ServiceID.MatchString(id) {
			return projection, errors.New("compiled backup resource identity is invalid")
		}
		resource, found := state.StorageResources[id]
		if !found {
			return projection, fmt.Errorf("compiled backup resource %q is missing", id)
		}
		if resource.Backup == nil {
			return projection, fmt.Errorf("compiled backup resource %q is invalid", id)
		}
		path, err := backupPath(resource.Path, fmt.Sprintf("compiled backup resource %q path", id))
		if err != nil {
			return projection, err
		}
		if seenPaths[path] {
			return projection, fmt.Errorf("multiple backup resources resolve to the same path %q", resource.Path)
		}
		seenPaths[path] = true
		entry /*@@@*/ := backupResource{ID: id, Path: resource.Path, Dataset: resource.Dataset, StateClass: resource.StateClass,
			Scope: cmp.Or(resource.Scope, "system"), Consistency: cmp.Or(resource.Backup.Consistency, "filesystem")}
		switch entry.Consistency {
		case "filesystem", "none":
			entry.ResticSource = &entry.Path
			if seenResticSources[path] {
				return projection, fmt.Errorf("multiple backup resources resolve to the same restic source %q", resource.Path)
			}
			paths = append( /*@ perm(1/2), @*/ paths, resource.Path)
			seenResticSources[path] = true
		case "zfs-snapshot":
			if resource.Dataset == nil || *resource.Dataset == "" {
				return projection, fmt.Errorf("backup resource %q requires dataset for zfs-snapshot consistency", id)
			}
			if seenDatasets[*resource.Dataset] {
				return projection, fmt.Errorf("multiple backup resources share the same dataset %q", *resource.Dataset)
			}
			seenDatasets[*resource.Dataset] = true
		case "native-dump":
			entry.NativeDump, err = state.resolveNativeDump(id)
			if err != nil {
				return projection, err
			}
			artifact := entry.NativeDump.ArtifactPath
			artifactPath := filepath.Clean(artifact)
			if seenResticSources[artifactPath] {
				return projection, fmt.Errorf("multiple backup resources resolve to the same restic source %q (native-dump artifact)", artifact)
			}
			seenResticSources[artifactPath] = true
		default:
			return projection, fmt.Errorf("backup resource %q has unsupported consistency %q", id, entry.Consistency)
		}
		inventory.Resources = append( /*@ perm(1/2), @*/ inventory.Resources, entry)
	}
	for _, resource := range inventory.Resources {
		if resource.NativeDump != nil && seenPaths[filepath.Clean(resource.NativeDump.ArtifactPath)] {
			return projection, fmt.Errorf("native-dump artifact path %q collides with backup resource path", resource.NativeDump.ArtifactPath)
		}
	}
	slices.Sort(paths)
	var content /*@@@*/ strings.Builder
	for _, path := range paths {
		content.WriteString(path)
		content.WriteByte('\n')
	}
	return backupProjection{Inventory: inventory, Paths: content.String()}, nil
}

func decodeBackupEffective(raw []byte) (backupEffective, error) {
	var state backupEffective
	if err := json.Unmarshal(raw, &state); err != nil {
		return state, err
	}
	state.stagingRoot = environmentOr("NAS_V2_BACKUP_STAGING", backupStagingPath)
	if err := json.Unmarshal([]byte(environmentOr("NAS_V2_BACKUP_ARTIFACT_RELOCATIONS", "{}")), &state.artifactRelocations); err != nil {
		return state, fmt.Errorf("invalid platform backup artifact relocations: %w", err)
	}
	return state, nil
}

func runBackupProjection(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("backup-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	native := flags.String("native-dump", "", "resolve only the preparation job for this resource")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxEffectiveBytes+1))
	if err == nil && len(raw) > maxEffectiveBytes {
		err = errors.New("effective backup state exceeds its size limit")
	}
	var state /*@@@*/ backupEffective
	if err == nil {
		state, err = decodeBackupEffective(raw)
	}
	if err == nil {
		var result any
		if *native != "" {
			result, err = state.resolveNativeDump(*native)
		} else {
			result, err = projectBackup(state)
		}
		if err == nil {
			err = json.NewEncoder(stdout).Encode(result)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
