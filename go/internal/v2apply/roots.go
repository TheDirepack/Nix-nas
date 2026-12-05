package v2apply

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

// roots confines every bundle operation to directories the apply worker owns.
// Symbolic links beneath a root may not reference a location outside it, so a
// replaced output directory cannot redirect a write into /etc.
type roots struct {
	entries []rootEntry
}

type rootEntry struct {
	path string
	root *os.Root
}

// openRoots opens each configured output root. The shallowest roots win so a
// nested root cannot widen the permitted tree.
func openRoots(candidates []string) (*roots, error) {
	cleaned := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if !filepath.IsAbs(candidate) {
			return nil, fmt.Errorf("projection root is not absolute: %q", candidate)
		}
		cleaned = append(cleaned, filepath.Clean(candidate))
	}
	sort.Slice(cleaned, func(i, j int) bool {
		if len(cleaned[i]) != len(cleaned[j]) {
			return len(cleaned[i]) < len(cleaned[j])
		}
		return cleaned[i] < cleaned[j]
	})
	set := &roots{}
	closeAll := func() {
		for _, entry := range set.entries {
			_ = entry.root.Close()
		}
	}
	for _, candidate := range cleaned {
		if candidate == string(filepath.Separator) {
			closeAll()
			return nil, errors.New("projection root may not be the filesystem root")
		}
		covered := false
		for _, entry := range set.entries {
			if rel, err := filepath.Rel(entry.path, candidate); err == nil && filepath.IsLocal(rel) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		root, err := os.OpenRoot(candidate)
		if errors.Is(err, fs.ErrNotExist) {
			// The root itself is configured by the unit, so creating it is
			// safe; every write beneath it still goes through the root.
			if mkErr := os.MkdirAll(candidate, 0o755); mkErr == nil {
				root, err = os.OpenRoot(candidate)
			}
		}
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("unable to open projection root %s: %w", candidate, err)
		}
		set.entries = append(set.entries, rootEntry{path: candidate, root: root})
	}
	// Longest path first so locate picks the most specific root.
	sort.SliceStable(set.entries, func(i, j int) bool { return len(set.entries[i].path) > len(set.entries[j].path) })
	return set, nil
}

// rootsFor prefers the caller's explicit roots and otherwise falls back to the
// common ancestor of every destination. The fallback keeps the JSON worker
// contract compatible while still refusing to touch anything outside the
// bundle's own tree.
func rootsFor(req Request) (*roots, error) {
	candidates := req.Roots
	if len(candidates) == 0 {
		paths := make([]string, 0, len(req.Files)+len(req.Remove))
		for _, file := range req.Files {
			paths = append(paths, file.Path)
		}
		paths = append(paths, req.Remove...)
		ancestor, err := commonAncestor(paths)
		if err != nil {
			return nil, err
		}
		candidates = []string{ancestor}
	}
	return openRoots(candidates)
}

// commonAncestor returns the deepest directory shared by every path.
func commonAncestor(paths []string) (string, error) {
	if len(paths) == 0 {
		return "", errors.New("projection bundle has no destinations")
	}
	var shared []string
	for i, path := range paths {
		if !filepath.IsAbs(path) {
			return "", fmt.Errorf("projection destination is not absolute: %q", path)
		}
		parts := strings.Split(filepath.Clean(filepath.Dir(path)), string(filepath.Separator))
		if i == 0 {
			shared = parts
			continue
		}
		limit := min(len(shared), len(parts))
		at := 0
		for at < limit && shared[at] == parts[at] {
			at++
		}
		shared = shared[:at]
	}
	if len(shared) < 2 {
		return "", errors.New("projection destinations do not share an output root")
	}
	ancestor := strings.Join(shared, string(filepath.Separator))
	if ancestor == "" {
		ancestor = string(filepath.Separator)
	}
	if !filepath.IsAbs(ancestor) {
		ancestor = string(filepath.Separator) + ancestor
	}
	return filepath.Clean(ancestor), nil
}

// locate maps an absolute destination onto its root and a root-relative name.
func (r *roots) locate(path string) (*os.Root, string, error) {
	if !filepath.IsAbs(path) {
		return nil, "", fmt.Errorf("projection destination is not absolute: %q", path)
	}
	clean := filepath.Clean(path)
	for _, entry := range r.entries {
		rel, err := filepath.Rel(entry.path, clean)
		if err != nil || !filepath.IsLocal(rel) {
			continue
		}
		return entry.root, rel, nil
	}
	return nil, "", fmt.Errorf("projection destination is outside the permitted output roots: %s", path)
}

func (r *roots) absolute(path string) (string, error) {
	for _, entry := range r.entries {
		rel, err := filepath.Rel(entry.path, filepath.Clean(path))
		if err == nil && filepath.IsLocal(rel) {
			return filepath.Join(entry.path, rel), nil
		}
	}
	return "", fmt.Errorf("projection destination is outside the permitted output roots: %s", path)
}

func (r *roots) lstat(path string) (os.FileInfo, error) {
	root, rel, err := r.locate(path)
	if err != nil {
		return nil, err
	}
	return root.Lstat(rel)
}

func (r *roots) remove(path string) error {
	root, rel, err := r.locate(path)
	if err != nil {
		return err
	}
	return root.Remove(rel)
}

// pair resolves two names and refuses to link or rename across roots.
func (r *roots) pair(oldPath, newPath string) (*os.Root, string, string, error) {
	root, oldRel, err := r.locate(oldPath)
	if err != nil {
		return nil, "", "", err
	}
	newRoot, newRel, err := r.locate(newPath)
	if err != nil {
		return nil, "", "", err
	}
	if root != newRoot {
		return nil, "", "", errors.New("projection transaction may not cross output roots")
	}
	return root, oldRel, newRel, nil
}

func (r *roots) rename(oldPath, newPath string) error {
	root, oldRel, newRel, err := r.pair(oldPath, newPath)
	if err != nil {
		return err
	}
	return root.Rename(oldRel, newRel)
}

func (r *roots) link(oldPath, newPath string) error {
	root, oldRel, newRel, err := r.pair(oldPath, newPath)
	if err != nil {
		return err
	}
	return root.Link(oldRel, newRel)
}

func (r *roots) Close() error {
	var failures error
	for _, entry := range r.entries {
		failures = errors.Join(failures, entry.root.Close())
	}
	return failures
}

// createTemp creates an exclusively owned staging file beneath dir.
func createTemp(root *os.Root, dir, pattern string) (*os.File, string, error) {
	for range 10_000 {
		name := filepath.Join(dir, pattern+randomHex(8))
		file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return file, name, nil
	}
	return nil, "", errors.New("unable to allocate a unique staging file")
}

func randomHex(size int) string {
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		// crypto/rand failures are unrecoverable; a time-derived suffix would
		// still be exclusive because the create uses O_EXCL.
		return fmt.Sprintf("%x", os.Getpid())
	}
	return hex.EncodeToString(buffer)
}
