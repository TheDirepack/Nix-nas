package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
	"github.com/TheDirepack/Nix-nas/go/internal/v2service"
)

var (
	reconcileDropIn         = regexp.MustCompile(`^([A-Za-z0-9_.@:-]+\.(?:service|timer|target))\.d/50-nas-v2\.conf$`)
	reconcileContainer      = regexp.MustCompile(`^nas-v2-([a-z][a-z0-9-]{0,63})\.container$`)
	reconcileDirectNetwork  = regexp.MustCompile(`^nas-v2-net-([a-z][a-z0-9-]{0,63})\.network$`)
	reconcileSessionNetwork = regexp.MustCompile(`^nas-v2-snet-([a-z][a-z0-9-]{0,63})\.network$`)
	reconcileQuadlet        = regexp.MustCompile(`^nas-v2-[A-Za-z0-9_.@:-]+\.(?:container|pod|network|volume|kube|image|build)$`)
)

func safeReconcileUnit(unit string) bool {
	return projectionUnit(unit) && len(unit) > len(filepath.Ext(unit)) && v2request.SafeSystemdUnitToken(unit)
}

// protectedTarget is the one appliance unit the projection itself drops into.
const protectedTarget = "nas-protected-services.target"

// reconcileOwnable reports whether the reconciler may link, start or stop the
// unit: one V2 generated or a document adopted, never an appliance unit.
func reconcileOwnable(unit string) bool {
	return safeReconcileUnit(unit) && v2service.Owned(unit)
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
	drift                     bool
}

func ownedProjectionRoots(projection string) ([]string, error) {
	current, err := filepath.EvalSymlinks(projection)
	if err != nil {
		return nil, fmt.Errorf("projection root is unavailable: %s: %w", projection, err)
	}
	roots := []string{current}
	generations := filepath.Join(filepath.Dir(projection), "generations")
	if ensureRealDirectory(generations) != nil {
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
		if path != current && ensureRealDirectory(path) == nil {
			roots = append( /*@ perm(1/2), @*/ roots, path)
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
		if !beneathPath(root, resolved) {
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

func (runtime runtimeProjection) unit(relative string) (string, error) {
	if !runtime.quadlet {
		if reconcileOwnable(relative) {
			return relative, nil
		}
		if submatch := reconcileDropIn.FindStringSubmatch(relative); submatch != nil && (reconcileOwnable(submatch[1]) || submatch[1] == protectedTarget) {
			return submatch[1], nil
		}
		return "", fmt.Errorf("unsafe generated systemd target %q", relative)
	}
	if submatch := reconcileContainer.FindStringSubmatch(relative); submatch != nil {
		return "nas-v2-" + submatch[1] + ".service", nil
	}
	if submatch := reconcileDirectNetwork.FindStringSubmatch(relative); submatch != nil {
		return "nas-v2-" + submatch[1] + ".service", nil
	}
	if submatch := reconcileSessionNetwork.FindStringSubmatch(relative); submatch != nil {
		return "nas-v2-session-" + submatch[1] + ".target", nil
	}
	if !reconcileQuadlet.MatchString(relative) {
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
	if _, err := runtime.unit(relative); err != nil {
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
	return replaceGenerationLink(target, source, syncArtifactDirectory)
}

func (runtime runtimeProjection) updateLinks(links map[string]string) error {
	for _, name := range sortedStringKeys(links) {
		if err := runtime.setLink(name, links[name]); err != nil {
			return err
		}
	}
	return nil
}

func projectionFileHash(path string) (sum string, err error) {
	// @ share err
	file /*@@@*/, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- validated immutable generation file
	if err != nil {
		return "", err
	}
	defer closeInto(&err, file)
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func (runtime runtimeProjection) projectionLinkHash(source, target string) (sum string, err error) {
	// @ share err
	const ownerPrefix, ownerSuffix = "nas-v2-", ".service"
	owner := strings.TrimSuffix(strings.TrimPrefix(target, ownerPrefix), ownerSuffix)
	if !strings.HasPrefix(target, ownerPrefix) || !strings.HasSuffix(target, ownerSuffix) ||
		!v2ServiceID.MatchString(owner) || filepath.Base(source) != target {
		return projectionFileHash(source)
	}

	descriptor := filepath.Join(filepath.Dir(filepath.Dir(source)), "descriptors", owner+".exec.json")
	credential, err := systemdAttachmentLiteral(execDescriptorID+":"+descriptor, "exec descriptor credential")
	if err != nil {
		return projectionFileHash(source)
	}
	file /*@@@*/, err := os.OpenFile(source, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- validated immutable generation file
	if err != nil {
		return "", err
	}
	defer closeInto(&err, file)
	raw, err := io.ReadAll(io.LimitReader(file, maxEffectiveBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxEffectiveBytes {
		return "", errors.New("generated unit exceeds its size limit")
	}

	// Only the reserved credential directive has a generation-local path
	// whose rotation should leave an unchanged workload in recovery.
	directive := "\nLoadCredential=" + credential + "\n"
	contents := string(raw)
	if strings.Contains(contents, directive) {
		descriptor, err = resolveGeneratedFile(descriptor, runtime.generationRoots[:1])
		if err != nil {
			return "", err
		}
		digest, err := projectionFileHash(descriptor)
		if err != nil {
			return "", err
		}
		contents = strings.Replace(contents, directive, "\nLoadCredential="+execDescriptorID+":"+digest+"\n", 1)
	}
	digest /*@@@*/ := sha256.Sum256([]byte(contents))
	return fmt.Sprintf("%x", digest), nil
}

func (runtime runtimeProjection) parseLinks(links []reconcileLink) (projectedLinks, error) {
	data := projectedLinks{sources: map[string]string{}, hashes: map[string]string{}, affected: map[string]string{}}
	for _, entry := range links {
		unit, err := runtime.unit(entry.Target)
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
		digest, err := runtime.projectionLinkHash(source, entry.Target)
		if err != nil {
			return data, err
		}
		live, _, err := runtime.ownedTarget(entry.Target)
		if err != nil {
			return data, err
		}
		data.sources[entry.Target], data.hashes[entry.Target], data.affected[entry.Target] = source, digest, unit
		data.drift = data.drift || live != source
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
	if err := ensureRealDirectory(runtime.path); errors.Is(err, os.ErrNotExist) {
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
			if _, err := runtime.unit(name); err != nil {
				continue
			}
			info, err := os.Lstat(filepath.Join(runtime.path, name))
			if err != nil || info.Mode()&os.ModeSymlink == 0 {
				continue
			}
		} else if entry.Type()&os.ModeSymlink == 0 || !strings.HasPrefix(name, "nas-v2-") {
			continue
		}
		if _, err := runtime.unit(name); err != nil {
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
	for _, name := range sortedStringKeys(names) {
		source, _, err := runtime.ownedTarget(name)
		if err != nil {
			return nil, err
		}
		names[name] = source
	}
	return names, nil
}
