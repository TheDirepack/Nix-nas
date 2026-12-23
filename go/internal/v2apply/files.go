package v2apply

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
// @ ensures err == nil ==> forall j int :: { &res.Data[j] } 0 <= j && j < len(res.Data) ==> acc(&res.Data[j])
func (r *roots) readFile(path string) (res File, err error) {
	root, relative, err := r.locate(path)
	if err != nil {
		return File{}, err
	}
	fd, err := root.OpenFile(relative, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- the path is resolved beneath an output root
	if err != nil {
		return File{}, err
	}
	defer fd.Close()
	info, err := fd.Stat()
	if err != nil {
		return File{}, err
	}
	if !info.Mode().IsRegular() {
		return File{}, fmt.Errorf("unexpected non-regular projection destination: %s", path)
	}
	data, err := io.ReadAll(fd)
	return File{Path: path, Data: data, Mode: info.Mode().Perm()}, err
}

// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
func (r *roots) prepare(file File) (string, error) {
	root, relative, err := r.locate(file.Path)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(relative)
	if err := root.MkdirAll(dir, 0o777); err != nil { // #nosec G301 -- keep inherited umask for projection parents
		return "", err
	}
	staged, name, err := createTemp(root, dir, "."+filepath.Base(relative)+".")
	if err != nil {
		return "", err
	}
	if err := writeStaged(staged, file); err != nil {
		return "", errors.Join(err, root.Remove(name))
	}
	return filepath.Join(root.Name(), name), nil
}

func writeStaged(staged *os.File, file File) error {
	err := syncStaged(staged, file)
	return errors.Join(err, staged.Close())
}

func syncStaged(staged *os.File, file File) error {
	if _, err := staged.Write(file.Data); err != nil {
		return err
	}
	if err := staged.Chmod(file.Mode); err != nil {
		return err
	}
	return staged.Sync()
}

// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
func (r *roots) backupLink(path string) (string, error) {
	root, relative, err := r.locate(path)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(relative)
	staged, name, err := createTemp(root, dir, "."+filepath.Base(relative)+".")
	if err != nil {
		return "", err
	}
	if err := errors.Join(staged.Close(), root.Remove(name)); err != nil {
		return "", err
	}
	// link(2) preserves the symlink itself, including a dangling destination.
	if err := root.Link(relative, name); err != nil {
		return "", err
	}
	return filepath.Join(root.Name(), name), nil
}

// @ requires acc(&r.entries, _)
// @ requires forall j int :: { &r.entries[j] } 0 <= j && j < len(r.entries) ==> acc(&r.entries[j], _)
func (r *roots) syncDir(dir string) error {
	root, relative, err := r.locate(dir)
	if err != nil {
		return err
	}
	fd, err := root.Open(relative)
	if err != nil {
		return err
	}
	return errors.Join(fd.Sync(), fd.Close())
}

// PrepareStorage confines storage preparation to the common ancestor of the requested paths.
// @ requires ctx != nil
// @ requires forall j int :: { &paths[j] } 0 <= j && j < len(paths) ==> acc(&paths[j], _)
func PrepareStorage(ctx context.Context, paths []string) error {
	if len(paths) == 0 {
		return ctx.Err()
	}
	ancestor, err := commonAncestor(paths)
	if err != nil {
		return err
	}
	return PrepareStorageIn(ctx, ancestor, paths)
}

// PrepareStorageIn creates and chowns service storage directories, but only
// when every path stays beneath root.
// @ requires ctx != nil
// @ requires forall j int :: { &paths[j] } 0 <= j && j < len(paths) ==> acc(&paths[j], _)
func PrepareStorageIn(ctx context.Context, root string, paths []string) error {
	if root == "" {
		return PrepareStorage(ctx, paths)
	}
	rootSet, err := openRoots([]string{root})
	if err != nil {
		return err
	}
	defer rootSet.Close()
	strict := os.Geteuid() == 0
	gid := -1
	if strict {
		group, err := user.LookupGroup("nas-operations")
		if err != nil {
			return errors.New("unable to prepare service storage directory: nas-operations group is missing")
		}
		gid, err = strconv.Atoi(group.Gid)
		if err != nil {
			return fmt.Errorf("unable to prepare service storage directory: %w", err)
		}
		if gid < 0 {
			return errors.New("unable to prepare service storage directory: invalid group ID")
		}
	}
	// @ assert !strict || gid >= 0
	// @ invariant forall j int :: { &paths[j] } 0 <= j && j < len(paths) ==> acc(&paths[j], _)
	// @ invariant acc(&rootSet.entries, _)
	// @ invariant forall j int :: { &rootSet.entries[j] } 0 <= j && j < len(rootSet.entries) ==> acc(&rootSet.entries[j], _)
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry, relative, err := rootSet.locate(path)
		if err != nil {
			return err
		}
		if err := prepareStorageDir(entry, relative, gid); err != nil && strict {
			return fmt.Errorf("unable to prepare service storage directory %s: %w", path, err)
		}
	}
	return nil
}

func prepareStorageDir(root *os.Root, relative string, gid int) error {
	// Changing the attributes would trigger the source watch of the application.
	if info, err := root.Stat(relative); err == nil && info != nil && info.IsDir() && info.Mode().Perm() == 0o750 {
		return nil
	}
	if err := root.MkdirAll(relative, 0o777); err != nil { // #nosec G301 -- keep inherited umask for intermediate storage parents
		return err
	}
	if err := root.Chmod(relative, 0o750); err != nil { // #nosec G302 -- service storage is shared with nas-operations.
		return err
	}
	if gid >= 0 {
		return root.Chown(relative, 0, gid)
	}
	return nil
}
