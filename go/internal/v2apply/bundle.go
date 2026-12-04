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
	return c.ctx.Err()
}

func Run(ctx context.Context, req Request) error {
	return run(ctx, req, contextCheckpoint{ctx: ctx})
}

func run(ctx context.Context, req Request, check checkpoint) error {
	entries, err := entriesFor(req)
	if err != nil {
		return fmt.Errorf("%s: %w", Staging, err)
	}
	phase, err := applyBundle(ctx, req, entries, check)
	if err != nil {
		err = fmt.Errorf("%s: %w", phase, err)
		if !req.Unpublished {
			err = errors.Join(err, rollback(entries, check))
		}
	}
	return errors.Join(err, cleanup(entries))
}

func applyBundle(ctx context.Context, req Request, entries []entry, check checkpoint) (Phase, error) {
	changed := make([]string, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		if err := check.Check(Staging, e.file.Path); err != nil {
			return Staging, err
		}
		needed, err := e.stage(req.Unpublished)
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

	for i := range entries {
		e := &entries[i]
		if e.staged == "" && !(e.remove && e.backup != "") {
			continue
		}
		if err := check.Check(Apply, e.file.Path); err != nil {
			return Apply, err
		}
		if err := e.install(req.Unpublished); err != nil {
			return Apply, err
		}
	}

	for _, e := range entries {
		if err := check.Check(Verification, e.file.Path); err != nil {
			return Verification, err
		}
		if err := e.verify(); err != nil {
			return Verification, err
		}
	}

	dirs := make(map[string]bool)
	for _, e := range entries {
		if e.applied {
			dirs[filepath.Dir(e.file.Path)] = true
		}
	}
	for dir := range dirs {
		if err := check.Check(Commit, dir); err != nil {
			return Commit, err
		}
		if err := syncDir(dir); err != nil {
			return Commit, err
		}
	}
	return Commit, ctx.Err()
}

func entriesFor(req Request) ([]entry, error) {
	entries := make([]entry, 0, len(req.Files)+len(req.Remove))
	paths := make(map[string]bool)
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

func (e *entry) stage(unpublished bool) (bool, error) {
	path := e.file.Path
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if e.remove {
			return false, nil
		}
	case err != nil:
		return false, err
	case unpublished:
		return false, fmt.Errorf("unpublished generation destination already exists: %s", path)
	case !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0:
		return false, fmt.Errorf("unexpected non-regular projection destination: %s", path)
	default:
		current, err := readFile(path)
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
			e.backup, err = prepare(current)
		} else {
			e.backup, err = backupLink(path)
		}
		if err != nil {
			return false, err
		}
	}
	if !e.remove {
		e.staged, err = prepare(e.file)
		if err != nil {
			return false, err
		}
	}
	return true, nil
}

func (e *entry) install(unpublished bool) error {
	var err error
	switch v2request.SelectInstallOperation(unpublished, e.remove) {
	case v2request.DisallowedInstall:
		return errors.New("unpublished generation cannot remove a projection")
	case v2request.RemoveProjection:
		err = os.Remove(e.file.Path)
	case v2request.LinkNewProjection:
		// A candidate destination must remain unoccupied until publication.
		if err := os.Link(e.staged, e.file.Path); err != nil {
			return err
		}
		e.applied = true
		return os.Remove(e.staged)
	case v2request.RenameProjection:
		err = os.Rename(e.staged, e.file.Path)
	default:
		return errors.New("invalid projection install operation")
	}
	e.applied = err == nil
	return err
}

func (e entry) verify() error {
	if e.remove {
		_, err := os.Lstat(e.file.Path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stale projection still present or unreadable: %s: %v", e.file.Path, err)
	}
	got, err := readFile(e.file.Path)
	if err != nil {
		return err
	}
	if got.Mode != e.file.Mode || !bytes.Equal(got.Data, e.file.Data) {
		return fmt.Errorf("projection read-back differs: %s", e.file.Path)
	}
	return nil
}

func rollback(entries []entry, check checkpoint) error {
	var failures error
	for i := len(entries) - 1; i >= 0; i-- {
		e := &entries[i]
		if !e.applied {
			continue
		}
		path := e.file.Path
		if err := restore(e, check); err != nil {
			failures = errors.Join(failures, fmt.Errorf("%s %s (prior copy: %q): %w", Rollback, path, e.backup, err))
			e.backup = ""
			continue
		}
		if err := syncDir(filepath.Dir(path)); err != nil {
			failures = errors.Join(failures, fmt.Errorf("%s %s: %w", Rollback, path, err))
		}
	}
	return failures
}

func restore(e *entry, check checkpoint) error {
	if err := check.Check(Rollback, e.file.Path); err != nil {
		return err
	}
	if e.backup != "" {
		return os.Rename(e.backup, e.file.Path)
	}
	err := os.Remove(e.file.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func cleanup(entries []entry) error {
	var failures error
	for _, e := range entries {
		for _, path := range []string{e.staged, e.backup} {
			if path == "" {
				continue
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				failures = errors.Join(failures, fmt.Errorf("clean up staged projection: %w", err))
			}
		}
	}
	return failures
}
