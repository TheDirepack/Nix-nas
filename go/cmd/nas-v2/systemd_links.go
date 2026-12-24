package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

func safeReconcileUnit(unit string) bool {
	return projectionUnit(unit) && len(unit) > len(filepath.Ext(unit)) && nativerule.SafeSystemdUnitToken(unit)
}

// protectedTarget is the one appliance unit the projection itself drops into.
const protectedTarget = "nas-protected-services.target"

// reconcileOwnable reports whether the reconciler may link, start or stop the
// unit: one V2 generated or a document adopted, never an appliance unit.
func reconcileOwnable(unit string) bool {
	return safeReconcileUnit(unit) && workloadrule.Owned(unit)
}

type reconcileLink struct {
	Target string `json:"target"`
	Source string `json:"source"`
}

type runtimeProjection struct {
	path            string
	quadlet         bool
	generationRoots []string
}

type projectedLinks struct {
	sources, hashes, affected map[string]string
	// moved: a live link selects another generation. drift: its content differs too.
	moved, drift bool
}

func ownedProjectionRoots(projection string) ([]string, error) {
	current, err := filepath.EvalSymlinks(projection)
	if err != nil {
		return nil, fmt.Errorf("projection root is unavailable: %s: %w", projection, err)
	}
	roots := []string{current}
	generations := filepath.Join(filepath.Dir(projection), "generations")
	if statefile.EnsureRealDirectory(generations) != nil {
		return roots, nil
	}
	entries, err := os.ReadDir(generations)
	if err != nil {
		return roots, nil
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(generations, entry.Name(), "systemd")
		if path != current && statefile.EnsureRealDirectory(path) == nil {
			roots = append(roots, path)
		}
	}
	return roots, nil
}

func resolveGeneratedFile(source string, roots []string) (string, error) {
	path, err := syspath.NewAbs(source)
	if err != nil {
		return "", fmt.Errorf("generated source is not an absolute safe path: %s", source)
	}
	resolved, err := filepath.EvalSymlinks(path.String())
	if err != nil {
		return "", fmt.Errorf("unable to resolve generated path %s: %w", source, err)
	}
	for _, root := range roots {
		if !rootedfs.Beneath(root, resolved) {
			continue
		}
		info, err := os.Lstat(resolved)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("generated source is not a regular file: %s", source)
		}
		return resolved, nil
	}
	return "", fmt.Errorf("generated source is outside V2 systemd generation roots: %s", source)
}

// affectedUnit names the unit that a generated file changes.
func affectedUnit(relative string, quadlet bool) (string, error) {
	if !quadlet {
		if reconcileOwnable(relative) {
			return relative, nil
		}
		unit, ok := inputrule.Between(relative, "", ".d/50-nas-v2.conf")
		if ok && inputrule.Unit(unit, ".service", ".timer", ".target") && (reconcileOwnable(unit) || unit == protectedTarget) {
			return unit, nil
		}
		return "", fmt.Errorf("unsafe generated systemd target %q", relative)
	}
	if id, ok := inputrule.Generated(relative, "nas-v2-", ".container"); ok {
		return "nas-v2-" + id + ".service", nil
	}
	if id, ok := inputrule.Generated(relative, "nas-v2-net-", ".network"); ok {
		return "nas-v2-" + id + ".service", nil
	}
	if id, ok := inputrule.Generated(relative, "nas-v2-snet-", ".network"); ok {
		return "nas-v2-session-" + id + ".target", nil
	}
	if !projectionQuadlet(relative) || !strings.HasPrefix(relative, "nas-v2-") || !nativerule.SafeSystemdUnitToken(relative) {
		return "", fmt.Errorf("unsafe generated Quadlet target %q", relative)
	}
	suffix := filepath.Ext(relative)
	name := strings.TrimSuffix(relative, suffix)
	switch suffix {
	case ".network", ".pod", ".volume", ".image", ".build":
		name += "-" + suffix[1:]
	}
	return name + ".service", nil
}

func (runtime runtimeProjection) target(relative string) (string, error) {
	if _, err := affectedUnit(relative, runtime.quadlet); err != nil {
		return "", err
	}
	target := filepath.Join(runtime.path, relative)
	for _, dir := range []string{runtime.path, filepath.Dir(target)} {
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", fmt.Errorf("runtime projection parent is not a real directory: %s", dir)
		}
	}
	return target, nil
}

func (runtime runtimeProjection) ownedTarget(relative string) (source string, present bool, err error) {
	target, err := runtime.target(relative)
	if err != nil {
		return "", false, err
	}
	entry, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if entry.Mode()&os.ModeSymlink == 0 {
		return "", false, fmt.Errorf("refusing to overwrite non-V2 generated file %s", target)
	}
	link, err := os.Readlink(target)
	if err != nil {
		return "", true, err
	}
	if !filepath.IsAbs(link) {
		link = filepath.Join(filepath.Dir(target), link)
	}
	source, err = resolveGeneratedFile(link, runtime.generationRoots)
	if errors.Is(err, os.ErrNotExist) {
		// A pruned generation leaves a dangling symlink for reconciliation to repair.
		return "", true, nil
	}
	return source, true, err
}

func (runtime runtimeProjection) setLink(relative, source string) error {
	current, present, err := runtime.ownedTarget(relative)
	if err != nil {
		return err
	}
	target := filepath.Join(runtime.path, relative)
	parent := filepath.Dir(target)
	if source == "" {
		if !present {
			return nil
		}
		if err := os.Remove(target); err != nil {
			return err
		}
		if parent != runtime.path {
			// Other systemd drop-ins may share that directory.
			_ = os.Remove(parent)
		}
		return nil
	}
	source, err = resolveGeneratedFile(source, runtime.generationRoots)
	if err != nil {
		return err
	}
	if source == current {
		return nil
	}
	if err := os.MkdirAll(parent, 0o755); err != nil { // #nosec G301 -- native runtime directories contain references to immutable generations
		return err
	}
	return statefile.ReplaceLink(target, source, nascommon.FsyncDirectory)
}

func (runtime runtimeProjection) updateLinks(links map[string]string) error {
	for _, name := range slices.Sorted(maps.Keys(links)) {
		if err := runtime.setLink(name, links[name]); err != nil {
			return err
		}
	}
	return nil
}

// generatedFileHash hashes a generated unit without the path of its generation.
// The descriptors that a unit names move with every generation; their content
// is part of the fingerprint of the unit.
func generatedFileHash(path string, roots []string) (string, error) {
	raw, err := statefile.Read(path, true)
	if err != nil {
		return "", err
	}
	for _, root := range roots {
		if rootedfs.Beneath(root, path) {
			raw = bytes.ReplaceAll(raw, []byte(root+"/"), []byte("@generation@/"))
			break
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

func (runtime runtimeProjection) parseLinks(links []reconcileLink) (projectedLinks, error) {
	data := projectedLinks{sources: map[string]string{}, hashes: map[string]string{}, affected: map[string]string{}}
	for _, entry := range links {
		unit, err := affectedUnit(entry.Target, runtime.quadlet)
		if err != nil {
			return data, err
		}
		if _, found := data.sources[entry.Target]; found {
			return data, fmt.Errorf("duplicate generated target %q", entry.Target)
		}
		source, err := resolveGeneratedFile(entry.Source, runtime.generationRoots[:1])
		if err != nil {
			return data, err
		}
		digest, err := generatedFileHash(source, runtime.generationRoots)
		if err != nil {
			return data, err
		}
		live, _, err := runtime.ownedTarget(entry.Target)
		if err != nil {
			return data, err
		}
		data.sources[entry.Target], data.hashes[entry.Target], data.affected[entry.Target] = source, digest, unit
		data.moved = data.moved || live != source
		if live == source {
			continue
		}
		liveDigest := ""
		if live != "" {
			if liveDigest, err = generatedFileHash(live, runtime.generationRoots); err != nil {
				return data, err
			}
		}
		data.drift = data.drift || liveDigest != digest
	}
	return data, nil
}

func (runtime runtimeProjection) staleLinks(previous, requested map[string]string) (map[string]string, error) {
	stale := map[string]string{}
	for name := range previous {
		if _, found := requested[name]; !found {
			stale[name] = ""
		}
	}
	if err := statefile.EnsureRealDirectory(runtime.path); errors.Is(err, os.ErrNotExist) {
		return stale, nil
	} else if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(runtime.path)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() && !runtime.quadlet {
			name += "/50-nas-v2.conf"
			if _, err := affectedUnit(name, runtime.quadlet); err != nil {
				continue
			}
			info, err := os.Lstat(filepath.Join(runtime.path, name))
			if err != nil || info.Mode()&os.ModeSymlink == 0 {
				continue
			}
		} else if entry.Type()&os.ModeSymlink == 0 || !strings.HasPrefix(name, "nas-v2-") {
			continue
		}
		if _, err := affectedUnit(name, runtime.quadlet); err != nil {
			continue
		}
		if _, found := requested[name]; !found {
			stale[name] = ""
		}
	}
	return stale, nil
}

func (runtime runtimeProjection) snapshot(current, stale map[string]string) (map[string]string, error) {
	var names map[string]string
	if current != nil {
		names = make(map[string]string, len(current))
		maps.Copy(names, current)
	}
	maps.Copy(names, stale)
	for _, name := range slices.Sorted(maps.Keys(names)) {
		source, _, err := runtime.ownedTarget(name)
		if err != nil {
			return nil, err
		}
		names[name] = source
	}
	return names, nil
}
