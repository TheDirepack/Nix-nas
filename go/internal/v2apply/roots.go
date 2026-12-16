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

// @ ensures err == nil ==> res != "/"
func checkRootCandidate(candidate string) (res string, err error) {
	if !filepath.IsAbs(candidate) {
		return "", fmt.Errorf("projection root is not absolute: %q", candidate)
	}
	clean := filepath.Clean(candidate)
	if clean == "/" {
		return "", errors.New("projection root may not be the filesystem root")
	}
	return clean, nil
}

// openRoots opens each configured output root. The shallowest roots win so a
// nested root cannot widen the permitted tree.
// @ requires forall j int :: { &candidates[j] } 0 <= j && j < len(candidates) ==> acc(&candidates[j], _)
// @ ensures err == nil ==> res != nil && acc(&res.entries)
// @ ensures err == nil ==> forall j int :: { &res.entries[j] } 0 <= j && j < len(res.entries) ==> acc(&res.entries[j])
func openRoots(candidates []string) (res *roots, err error) {
	cleaned := make([]string, 0, len(candidates))
	// @ invariant forall j int :: { &candidates[j] } 0 <= j && j < len(candidates) ==> acc(&candidates[j], _)
	// @ invariant forall j int :: { &cleaned[j] } 0 <= j && j < len(cleaned) ==> acc(&cleaned[j])
	for _, candidate := range candidates {
		clean, err := checkRootCandidate(candidate)
		if err != nil {
			return nil, err
		}
		cleaned = append( /*@ perm(1/2), @*/ cleaned, clean)
	}
	// A cleaned parent path sorts before every descendant. Once opened,
	// it excludes all nested candidates, so the retained roots are disjoint.
	sort.Strings(cleaned)
	rootSet := &roots{}
	// @ invariant forall j int :: { &cleaned[j] } 0 <= j && j < len(cleaned) ==> acc(&cleaned[j], _)
	// @ invariant acc(&rootSet.entries)
	// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j])
	for _, candidate := range cleaned {
		covered := false
		opened := rootSet.entries
		// @ invariant 0 <= i && i <= len(opened)
		// @ invariant forall j int :: { &opened[j] } 0 <= j && j < len(opened) ==> acc(&opened[j])
		for i := 0; i < len(opened); i++ {
			entry := opened[i]
			if relative, err := filepath.Rel(entry.path, candidate); err == nil && filepath.IsLocal(relative) {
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
			if err = os.MkdirAll(candidate, 0o750); err == nil {
				root, err = os.OpenRoot(candidate)
			}
		}
		if err != nil {
			_ = rootSet.Close()
			return nil, fmt.Errorf("unable to open projection root %s: %w", candidate, err)
		}
		rootSet.entries = append( /*@ perm(1/2), @*/ rootSet.entries, rootEntry{path: candidate, root: root})
	}
	return rootSet, nil
}

// rootsFor prefers the caller's explicit roots and otherwise falls back to the
// common ancestor of every destination. The fallback keeps the JSON worker
// contract compatible while still refusing to touch anything outside the
// bundle's own tree.
// @ requires forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> acc(&req.Files[j], _)
// @ requires forall j int :: { &req.Remove[j] } 0 <= j && j < len(req.Remove) ==> acc(&req.Remove[j])
// @ requires forall j int :: { &req.Roots[j] } 0 <= j && j < len(req.Roots) ==> acc(&req.Roots[j], _)
// @ ensures err == nil ==> acc(&res.entries)
// @ ensures err == nil ==> forall j int :: { &res.entries[j] } 0 <= j && j < len(res.entries) ==> acc(&res.entries[j])
func rootsFor(req Request) (res *roots, err error) {
	candidates := req.Roots
	if len(candidates) == 0 {
		paths := make([]string, 0, len(req.Files)+len(req.Remove))
		// @ invariant forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> acc(&req.Files[j], _)
		// @ invariant forall j int :: { &paths[j] } 0 <= j && j < len(paths) ==> acc(&paths[j])
		for _, file := range req.Files {
			paths = append( /*@ perm(1/2), @*/ paths, file.Path)
		}
		paths = append( /*@ perm(1/2), @*/ paths, req.Remove...)
		ancestor, err := commonAncestor(paths)
		if err != nil {
			return nil, err
		}
		candidates = []string{ancestor}
	}
	return openRoots(candidates)
}

// commonAncestor returns the deepest directory shared by every path.
// @ requires forall j int :: { &paths[j] } 0 <= j && j < len(paths) ==> acc(&paths[j], _)
func commonAncestor(paths []string) (string, error) {
	if len(paths) == 0 {
		return "", errors.New("projection bundle has no destinations")
	}
	var commonParts []string
	// @ invariant forall j int :: { &paths[j] } 0 <= j && j < len(paths) ==> acc(&paths[j], _)
	// @ invariant forall j int :: { &commonParts[j] } 0 <= j && j < len(commonParts) ==> acc(&commonParts[j], _)
	for i, path := range paths {
		if !filepath.IsAbs(path) {
			return "", fmt.Errorf("projection destination is not absolute: %q", path)
		}
		parts := strings.Split(filepath.Clean(filepath.Dir(path)), "/")
		if i == 0 {
			commonParts = parts
			continue
		}
		limit := len(commonParts)
		if len(parts) < limit {
			limit = len(parts)
		}
		at := 0
		// @ invariant 0 <= at && at <= limit && limit <= len(commonParts) && limit <= len(parts)
		// @ invariant forall j int :: { &parts[j] } 0 <= j && j < len(parts) ==> acc(&parts[j], _)
		// @ invariant forall j int :: { &commonParts[j] } 0 <= j && j < len(commonParts) ==> acc(&commonParts[j], _)
		for at < limit && commonParts[at] == parts[at] {
			at++
		}
		commonParts = commonParts[:at]
	}
	if len(commonParts) < 2 {
		return "", errors.New("projection destinations do not share an output root")
	}
	ancestor := strings.Join(commonParts, "/")
	if ancestor == "" {
		ancestor = "/"
	}
	if !filepath.IsAbs(ancestor) {
		ancestor = "/" + ancestor
	}
	return filepath.Clean(ancestor), nil
}

// locate maps an absolute destination onto its root and a root-relative name.
// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
// @ ensures err == nil ==> len(relative) > 0 && relative[0] != '/'
func (r *roots) locate(path string) (root *os.Root, relative string, err error) {
	if !filepath.IsAbs(path) {
		return nil, "", fmt.Errorf("projection destination is not absolute: %q", path)
	}
	clean := filepath.Clean(path)
	opened := r.entries
	// @ invariant 0 <= i && i <= len(opened)
	// @ invariant forall j int :: { &opened[j] } 0 <= j && j < len(opened) ==> acc(&opened[j], _)
	for i := 0; i < len(opened); i++ {
		entry := opened[i]
		candidateRel, relErr := filepath.Rel(entry.path, clean)
		if relErr != nil || !filepath.IsLocal(candidateRel) {
			continue
		}
		return entry.root, candidateRel, nil
	}
	return nil, "", fmt.Errorf("projection destination is outside the permitted output roots: %s", path)
}

// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
// @ ensures err == nil ==> info != nil
func (r *roots) lstat(path string) (info os.FileInfo, err error) {
	root, relative, err := r.locate(path)
	if err != nil {
		return nil, err
	}
	return root.Lstat(relative)
}

// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
func (r *roots) remove(path string) error {
	root, relative, err := r.locate(path)
	if err != nil {
		return err
	}
	return root.Remove(relative)
}

// pair resolves two names and refuses to link or rename across roots.
// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
// @ ensures err == nil ==> len(oldRel) > 0 && oldRel[0] != '/' && len(newRel) > 0 && newRel[0] != '/'
func (r *roots) pair(oldPath, newPath string) (root *os.Root, oldRel, newRel string, err error) {
	root, oldRel, err = r.locate(oldPath)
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

// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
func (r *roots) rename(oldPath, newPath string) error {
	root, oldRel, newRel, err := r.pair(oldPath, newPath)
	if err != nil {
		return err
	}
	return root.Rename(oldRel, newRel)
}

// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
func (r *roots) link(oldPath, newPath string) error {
	root, oldRel, newRel, err := r.pair(oldPath, newPath)
	if err != nil {
		return err
	}
	return root.Link(oldRel, newRel)
}

// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
func (r *roots) Close() error {
	var failures error
	opened := r.entries
	// @ invariant 0 <= i && i <= len(opened)
	// @ invariant forall j int :: { &opened[j] } 0 <= j && j < len(opened) ==> acc(&opened[j], _)
	for i := 0; i < len(opened); i++ {
		entry := opened[i]
		failures = errors.Join(failures, entry.root.Close())
	}
	return failures
}

// createTemp creates an exclusively owned staging file beneath dir.
func createTemp(root *os.Root, dir, pattern string) (*os.File, string, error) {
	for attempt := 0; attempt < 10000; attempt++ {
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

// @ requires size >= 0
func randomHex(size int) string {
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		// crypto/rand failures are unrecoverable; a time-derived suffix would
		// still be exclusive because the create uses O_EXCL.
		return fmt.Sprintf("%x", os.Getpid())
	}
	return hex.EncodeToString(buffer)
}
