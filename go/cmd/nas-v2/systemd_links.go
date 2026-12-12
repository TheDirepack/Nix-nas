package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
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

type reconcileLink struct {
	Target string `json:"target"`
	Source string `json:"source"`
}

type runtimeProjection struct {
	path    string
	quadlet bool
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
		if safeReconcileUnit(relative) {
			return relative, nil
		}
		if match := reconcileDropIn.FindStringSubmatch(relative); match != nil && safeReconcileUnit(match[1]) {
			return match[1], nil
		}
		return "", fmt.Errorf("unsafe generated systemd target %q", relative)
	}
	if match := reconcileContainer.FindStringSubmatch(relative); match != nil {
		return "nas-v2-" + match[1] + ".service", nil
	}
	if match := reconcileDirectNetwork.FindStringSubmatch(relative); match != nil {
		return "nas-v2-" + match[1] + ".service", nil
	}
	if match := reconcileSessionNetwork.FindStringSubmatch(relative); match != nil {
		return "nas-v2-session-" + match[1] + ".target", nil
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

func projectionFileHash(path string) (sum string, err error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- validated immutable generation file
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}
