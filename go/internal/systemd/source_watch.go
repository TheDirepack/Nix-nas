package systemd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

type WatchedService struct {
	Managed bool
	Enabled *bool
	Runtime struct {
		Type, Source string
	}
}

func sourceWatchPathValue(path string) (string, error) {
	if !nativerule.SafeDirectiveValue(path) {
		return "", errors.New("managed source path contains a forbidden control character")
	}
	if strings.TrimRight(path, " \t\v\f\\") != path {
		return "", errors.New("managed source path has an ending systemd cannot preserve")
	}
	return strings.ReplaceAll(path, "%", "%%"), nil
}

// Keep parent segments for the kernel to resolve in symlink targets.
func sourcePathParent(path string) string {
	path = strings.TrimRight(path, "/")
	i := strings.LastIndexByte(path, '/')
	if i < 1 {
		return "/"
	}
	return path[:i]
}

func sourceLinkParents(root, source string) ([]string, error) {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	directories := map[string]bool{}
	seen := map[string]bool{}
	pending := []string{source}
	for len(pending) != 0 {
		path := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for component := path; ; component = sourcePathParent(component) {
			if component == root || component == resolvedRoot || component == "/" {
				break
			}
			info, err := os.Lstat(component)
			if err != nil || info.Mode()&os.ModeSymlink == 0 {
				continue
			}
			parent, err := filepath.EvalSymlinks(sourcePathParent(component))
			if err != nil {
				return nil, err
			}
			link := filepath.Join(parent, filepath.Base(component))
			if seen[link] {
				continue
			}
			if len(seen) >= 255 {
				return nil, errors.New("too many managed source symlinks")
			}
			seen[link] = true
			if rootedfs.Beneath(resolvedRoot, link) {
				directories[parent] = true
			}
			// Follow raw link targets to keep selectors reached through other links.
			target, err := os.Readlink(link)
			if err != nil {
				return nil, err
			}
			if !filepath.IsAbs(target) {
				target = strings.TrimSuffix(parent, "/") + "/" + target
			}
			pending = append(pending, target)
		}
	}
	result := make([]string, 0, len(directories))
	for parent := range directories {
		result = append(result, parent)
	}
	return result, nil
}

func renderSourceWatch(serviceID string, paths []string) (string, error) {
	var unit strings.Builder
	fmt.Fprintf(&unit, "[Unit]\nDescription=Managed Services V2 source watch for %s\n\n[Path]\n", serviceID)
	for _, path := range paths {
		value, err := sourceWatchPathValue(path)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&unit, "PathChanged=%s\n", value)
	}
	// An upload changes many files, some while an apply already runs. The marker
	// that this unit writes keeps the later ones.
	unit.WriteString("Unit=nas-managed-services-source-dirty.service\nTriggerLimitIntervalSec=60\nTriggerLimitBurst=100\n\n[Install]\nWantedBy=multi-user.target\n")
	return unit.String(), nil
}

func SourceWatches(root string, services map[string]WatchedService, skipped map[string]string) (map[string]string, error) {
	units := map[string]string{}
	ids := make([]string, 0, len(services))
	for id := range services {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		service := services[id]
		if !service.Managed || service.Enabled != nil && !*service.Enabled {
			continue
		}
		if !routerule.ValidID(id) {
			return nil, errors.New("invalid managed source service ID")
		}
		serviceRoot := filepath.Join(root, id)
		var configured string
		var paths []string
		var err error
		switch service.Runtime.Type {
		case "compose", "vm", "quadlet":
			configured, err = appsource.ManagedPath(serviceRoot, id, service.Runtime.Source, 0)
			paths = []string{configured}
		case "python":
			var source appsource.Python
			source, err = appsource.ReadPython(root, id, service.Runtime.Source)
			configured, paths = source.Path, source.Directories
		default:
			continue
		}
		if err != nil {
			if skipped[id] == "" {
				return nil, err
			}
			// Watch for the repair of an application that was left out.
			configured, paths = serviceRoot, []string{serviceRoot}
		}
		parents, err := sourceLinkParents(serviceRoot, configured)
		if err != nil {
			return nil, fmt.Errorf("unable to inspect managed source symlink parents: %w", err)
		}
		paths = append(paths, parents...)
		slices.Sort(paths)
		unit, err := renderSourceWatch(id, slices.Compact(paths))
		if err != nil {
			return nil, err
		}
		units["nas-v2-source-"+id+".path"] = unit
	}
	return units, nil
}

func VerifySourceWatches(ctx context.Context, analyzer string, units map[string]string) error {
	if len(units) == 0 {
		return nil
	}
	dir, err := os.MkdirTemp("", "nas-v2-source-watch-verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	paths := make([]string, 0, len(units))
	for unit, content := range units {
		path := filepath.Join(dir, unit)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return err
		}
		paths = append(paths, path)
	}
	slices.Sort(paths)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := append([]string{"verify", "--recursive-errors=one"}, paths...)
	// #nosec G204 G702 -- The analyzer is provided by the installed reconcile wrapper.
	output, err := exec.CommandContext(ctx, analyzer, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-analyze rejected generated source watches: %.4000s: %w", strings.TrimSpace(string(output)), err)
	}
	return nil
}
