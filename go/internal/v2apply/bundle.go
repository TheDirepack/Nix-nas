// Package v2apply applies rendered Managed Services projections as file transactions.
package v2apply

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
)

type Phase string

const (
	Staging      Phase = "staging"
	Apply        Phase = "apply"
	Verification Phase = "verification"
	Commit       Phase = "commit"
	Rollback     Phase = "rollback"
)

type File struct {
	Path string      `json:"path"`
	Data []byte      `json:"data"`
	Mode fs.FileMode `json:"mode"`
}

type Request struct {
	Files       []File   `json:"files"`
	Remove      []string `json:"remove"`
	Changed     []string `json:"changed"`
	Unpublished bool     `json:"unpublished"`
	// Roots lists the output directories the worker may write beneath. When
	// empty the worker falls back to the destinations' common ancestor.
	Roots []string `json:"roots,omitempty"`
}

type entry struct {
	file    File
	remove  bool
	staged  string
	backup  string
	applied bool
}

type checkpoint interface {
	Check(Phase, string) error
}

type contextCheckpoint struct {
	ctx context.Context
}

func (c contextCheckpoint) Check(phase Phase, _ string) error {
	if phase == Rollback {
		return nil
	}
	if c.ctx == nil {
		return errors.New("projection checkpoint has no context")
	}
	return c.ctx.Err()
}

// Run stages and verifies the requested projection before committing it.
// @ requires ctx != nil
// @ requires forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> acc(&req.Files[j], _)
// @ requires forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> forall k int :: { &req.Files[j].Data[k] } 0 <= k && k < len(req.Files[j].Data) ==> acc(&req.Files[j].Data[k], _)
// @ requires forall j int :: { &req.Remove[j] } 0 <= j && j < len(req.Remove) ==> acc(&req.Remove[j])
// @ requires forall j int :: { &req.Roots[j] } 0 <= j && j < len(req.Roots) ==> acc(&req.Roots[j], _)
func Run(ctx context.Context, req Request) error {
	return run(ctx, req, contextCheckpoint{ctx: ctx})
}

// @ requires ctx != nil && check != nil
// @ requires forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> acc(&req.Files[j], _)
// @ requires forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> forall k int :: { &req.Files[j].Data[k] } 0 <= k && k < len(req.Files[j].Data) ==> acc(&req.Files[j].Data[k], _)
// @ requires forall j int :: { &req.Remove[j] } 0 <= j && j < len(req.Remove) ==> acc(&req.Remove[j])
// @ requires forall j int :: { &req.Roots[j] } 0 <= j && j < len(req.Roots) ==> acc(&req.Roots[j], _)
func run(ctx context.Context, req Request, check checkpoint) error {
	entries, err := entriesFor(req)
	if err != nil {
		return fmt.Errorf("%s: %w", Staging, err)
	}
	if len(entries) == 0 {
		if len(req.Changed) != 0 {
			return fmt.Errorf("%s: %w", Staging, errors.New("projection files changed while preparing the apply plan"))
		}
		return nil
	}
	rootSet, err := rootsFor(req)
	if err != nil {
		return fmt.Errorf("%s: %w", Staging, err)
	}
	defer rootSet.Close()
	phase, err := applyBundle(ctx, req, entries, check, rootSet)
	if err != nil {
		err = fmt.Errorf("%s: %w", phase, err)
		if !req.Unpublished {
			err = errors.Join(err, rollback(entries, check, rootSet))
		}
	}
	return errors.Join(err, cleanup(entries, rootSet))
}

// @ requires acc(&rootSet.entries, _)
// @ requires forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
// @ requires check != nil
// @ requires ctx != nil
// @ preserves forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
// @ requires forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> forall k int :: { &entries[j].file.Data[k] } 0 <= k && k < len(entries[j].file.Data) ==> acc(&entries[j].file.Data[k], _)
func applyBundle(ctx context.Context, req Request, entries []entry, check checkpoint, rootSet *roots) (Phase, error) {
	changed := make([]string, 0, len(entries))
	// @ invariant forall j int :: { &changed[j] } 0 <= j && j < len(changed) ==> acc(&changed[j])
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> forall k int :: { &entries[j].file.Data[k] } 0 <= k && k < len(entries[j].file.Data) ==> acc(&entries[j].file.Data[k], _)
	// @ invariant acc(&rootSet.entries, _)
	// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
	for i := range entries {
		e := &entries[i]
		if err := check.Check(Staging, e.file.Path); err != nil {
			return Staging, err
		}
		needed, err := e.stage(req.Unpublished, rootSet)
		if err != nil {
			return Staging, err
		}
		if needed {
			changed = append( /*@ perm(1/2), @*/ changed, e.file.Path)
		}
	}
	slices.Sort(changed)
	if !slices.Equal(changed, req.Changed) {
		return Staging, errors.New("projection files changed while preparing the apply plan")
	}

	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> forall k int :: { &entries[j].file.Data[k] } 0 <= k && k < len(entries[j].file.Data) ==> acc(&entries[j].file.Data[k], _)
	// @ invariant acc(&rootSet.entries, _)
	// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
	for i := range entries {
		e := &entries[i]
		if e.staged == "" && !(e.remove && e.backup != "") {
			continue
		}
		if err := check.Check(Apply, e.file.Path); err != nil {
			return Apply, err
		}
		if err := e.install(req.Unpublished, rootSet); err != nil {
			return Apply, err
		}
	}

	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> forall k int :: { &entries[j].file.Data[k] } 0 <= k && k < len(entries[j].file.Data) ==> acc(&entries[j].file.Data[k], _)
	// @ invariant acc(&rootSet.entries, _)
	// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
	for _, e := range entries {
		if err := check.Check(Verification, e.file.Path); err != nil {
			return Verification, err
		}
		if err := e.verify(rootSet); err != nil {
			return Verification, err
		}
	}

	dirs := make(map[string]bool)
	// @ invariant acc(dirs)
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ invariant acc(&rootSet.entries, _)
	// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
	for _, e := range entries {
		if e.applied {
			dirs[filepath.Dir(e.file.Path)] = true
		}
	}
	// @ invariant acc(dirs)
	// @ invariant acc(&rootSet.entries, _)
	// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
	for dir := range dirs {
		if err := check.Check(Commit, dir); err != nil {
			return Commit, err
		}
		if err := rootSet.syncDir(dir); err != nil {
			return Commit, err
		}
	}
	return Commit, ctx.Err()
}

// @ requires forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> acc(&req.Files[j], _)
// @ requires forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> forall k int :: { &req.Files[j].Data[k] } 0 <= k && k < len(req.Files[j].Data) ==> acc(&req.Files[j].Data[k], _)
// @ requires forall j int :: { &req.Remove[j] } 0 <= j && j < len(req.Remove) ==> acc(&req.Remove[j], _)
// @ ensures forall j int :: { &result[j] } 0 <= j && j < len(result) ==> acc(&result[j])
// @ ensures forall j int :: { &result[j] } 0 <= j && j < len(result) ==> forall k int :: { &result[j].file.Data[k] } 0 <= k && k < len(result[j].file.Data) ==> acc(&result[j].file.Data[k], _)
func entriesFor(req Request) (result []entry, err error) {
	entries := make([]entry, 0, len(req.Files)+len(req.Remove))
	paths := make(map[string]bool)
	// @ invariant forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> acc(&req.Files[j], _)
	// @ invariant forall j int :: { &req.Files[j] } 0 <= j && j < len(req.Files) ==> forall k int :: { &req.Files[j].Data[k] } 0 <= k && k < len(req.Files[j].Data) ==> acc(&req.Files[j].Data[k], _)
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> forall k int :: { &entries[j].file.Data[k] } 0 <= k && k < len(entries[j].file.Data) ==> acc(&entries[j].file.Data[k], _)
	// @ invariant acc(paths)
	for _, file := range req.Files {
		if file.Path == "" || file.Mode != file.Mode.Perm() {
			return nil, fmt.Errorf("invalid projection destination or mode: %q", file.Path)
		}
		key := filepath.Clean(file.Path)
		if paths[key] {
			return nil, fmt.Errorf("duplicate projection destination: %s", file.Path)
		}
		paths[key] = true
		entries = append( /*@ perm(1/2), @*/ entries, entry{file: file})
	}
	if req.Unpublished && len(req.Remove) > 0 {
		return nil, errors.New("unpublished generation unexpectedly contains stale files")
	}
	// @ invariant forall j int :: { &req.Remove[j] } 0 <= j && j < len(req.Remove) ==> acc(&req.Remove[j], _)
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> forall k int :: { &entries[j].file.Data[k] } 0 <= k && k < len(entries[j].file.Data) ==> acc(&entries[j].file.Data[k], _)
	// @ invariant acc(paths)
	for _, path := range req.Remove {
		if path == "" {
			return nil, errors.New("empty stale projection path")
		}
		key := filepath.Clean(path)
		if !paths[key] {
			paths[key] = true
			entries = append( /*@ perm(1/2), @*/ entries, entry{file: File{Path: path}, remove: true})
		}
	}
	return entries, nil
}

// @ requires acc(&rootSet.entries, _)
// @ requires forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
// @ preserves acc(e)
// @ requires forall j int :: { &e.file.Data[j] } 0 <= j && j < len(e.file.Data) ==> acc(&e.file.Data[j], _)
// @ ensures e.file.Data === old(e.file.Data)
func (e *entry) stage(unpublished bool, rootSet *roots) (bool, error) {
	path := e.file.Path
	info, err := rootSet.lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if e.remove {
			return false, nil
		}
	} else {
		if err != nil {
			return false, err
		}
		if unpublished {
			return false, fmt.Errorf("unpublished generation destination already exists: %s", path)
		}
		if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return false, fmt.Errorf("unexpected non-regular projection destination: %s", path)
		}
		current, err := rootSet.readFile(path)
		if info.Mode()&os.ModeSymlink != 0 && errors.Is(err, fs.ErrNotExist) {
			current = File{Mode: os.ModeSymlink}
			err = nil
		}
		if err != nil {
			return false, err
		}
		if !e.remove && current.Mode == e.file.Mode && bytes.Equal(current.Data, e.file.Data) {
			return false, nil
		}
		if info.Mode().IsRegular() {
			e.backup, err = rootSet.prepare(current)
		} else {
			e.backup, err = rootSet.backupLink(path)
		}
		if err != nil {
			return false, err
		}
	}
	if !e.remove {
		e.staged, err = rootSet.prepare(e.file)
		if err != nil {
			return false, err
		}
	}
	return true, nil
}

// @ requires acc(&rootSet.entries, _)
// @ requires forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
// @ preserves acc(e)
// @ ensures e.file.Data === old(e.file.Data)
func (e *entry) install(unpublished bool, rootSet *roots) error {
	var err error
	switch v2request.SelectInstallOperation(unpublished, e.remove) {
	case v2request.DisallowedInstall:
		return errors.New("unpublished generation cannot remove a projection")
	case v2request.RemoveProjection:
		err = rootSet.remove(e.file.Path)
	case v2request.LinkNewProjection:
		// A candidate destination must remain unoccupied until publication.
		if err := rootSet.link(e.staged, e.file.Path); err != nil {
			return err
		}
		e.applied = true
		return rootSet.remove(e.staged)
	case v2request.RenameProjection:
		err = rootSet.rename(e.staged, e.file.Path)
	default:
		return errors.New("invalid projection install operation")
	}
	e.applied = err == nil
	return err
}

// @ requires acc(&rootSet.entries, _)
// @ requires forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
// @ requires forall j int :: { &e.file.Data[j] } 0 <= j && j < len(e.file.Data) ==> acc(&e.file.Data[j], _)
func (e entry) verify(rootSet *roots) error {
	if e.remove {
		_, err := rootSet.lstat(e.file.Path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stale projection still present or unreadable: %s: %v", e.file.Path, err)
	}
	got, err := rootSet.readFile(e.file.Path)
	if err != nil {
		return err
	}
	if got.Mode != e.file.Mode || !bytes.Equal(got.Data, e.file.Data) {
		return fmt.Errorf("projection read-back differs: %s", e.file.Path)
	}
	return nil
}

// @ requires acc(&rootSet.entries, _)
// @ requires forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
// @ requires check != nil
// @ preserves forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
func rollback(entries []entry, check checkpoint, rootSet *roots) error {
	var failures error
	// @ invariant -1 <= i && i < len(entries)
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ invariant acc(&rootSet.entries, _)
	// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
	for i := len(entries) - 1; i >= 0; i-- {
		e := &entries[i]
		if !e.applied {
			continue
		}
		path := e.file.Path
		if err := restore(e, check, rootSet); err != nil {
			failures = errors.Join(failures, fmt.Errorf("%s %s (prior copy: %q): %w", Rollback, path, e.backup, err))
			e.backup = ""
			continue
		}
		if err := rootSet.syncDir(filepath.Dir(path)); err != nil {
			failures = errors.Join(failures, fmt.Errorf("%s %s: %w", Rollback, path, err))
		}
	}
	return failures
}

// @ requires acc(&rootSet.entries, _)
// @ requires forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
// @ requires check != nil
// @ preserves acc(e)
func restore(e *entry, check checkpoint, rootSet *roots) error {
	if err := check.Check(Rollback, e.file.Path); err != nil {
		return err
	}
	if e.backup != "" {
		return rootSet.rename(e.backup, e.file.Path)
	}
	err := rootSet.remove(e.file.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// @ requires acc(&rootSet.entries, _)
// @ requires forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
// @ preserves forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
func cleanup(entries []entry, rootSet *roots) error {
	var failures error
	// @ invariant forall j int :: { &entries[j] } 0 <= j && j < len(entries) ==> acc(&entries[j])
	// @ invariant acc(&rootSet.entries, _)
	// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
	for _, e := range entries {
		paths := []string{e.staged, e.backup}
		// @ invariant forall j int :: { &paths[j] } 0 <= j && j < len(paths) ==> acc(&paths[j], _)
		// @ invariant acc(&rootSet.entries, _)
		// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
		for _, path := range paths {
			if path == "" {
				continue
			}
			if err := rootSet.remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				failures = errors.Join(failures, fmt.Errorf("clean up staged projection: %w", err))
			}
		}
	}
	return failures
}
