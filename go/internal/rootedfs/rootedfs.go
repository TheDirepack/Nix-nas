// Package rootedfs creates files and directories that cannot leave an opened
// root directory: the files of a generation and the storage of the applications.
package rootedfs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

type File struct {
	Path string
	Data []byte
	Mode fs.FileMode
}

// relative names path as seen from root. A path outside root is refused.
//
// @ ensures err == nil ==> len(res) > 0 && res[0] != '/'
func relative(root, path string) (res string, err error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(path) {
		return "", fmt.Errorf("path is not absolute: %q", path)
	}
	name, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(name) {
		return "", fmt.Errorf("path %s is outside %s", path, root)
	}
	return name, nil
}

// Write creates the files of a new generation beneath its directory root. It
// never replaces a file. The caller discards the directory after an error, so
// nothing is undone here; the runtime directory does not survive a reboot, so
// nothing is synchronized either.
//
// @ requires ctx != nil
// @ requires forall i int :: { &files[i] } 0 <= i && i < len(files) ==> acc(&files[i], _)
func Write(ctx context.Context, root string, files []File) (err error) {
	// @ share err
	opened, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer closeInto(&err, opened)
	// @ invariant acc(&err)
	// @ invariant forall i int :: { &files[i] } 0 <= i && i < len(files) ==> acc(&files[i], _)
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		name, err := relative(root, file.Path)
		if err != nil {
			return err
		}
		if err := create(opened, name, file); err != nil {
			return fmt.Errorf("unable to write %s: %w", file.Path, err)
		}
	}
	return nil
}

func create(root *os.Root, name string, file File) error {
	if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil { // #nosec G301 -- systemd and Caddy read the generated files
		return err
	}
	output, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = output.Write(file.Data)
	return errors.Join(err, output.Chmod(file.Mode), output.Close())
}

// closeInto joins the close error into the caller's named result.
// @ preserves acc(err)
func closeInto(err *error, root *os.Root) {
	*err = errors.Join(*err, root.Close())
}

// PrepareStorage creates the directories of the applications beneath root.
//
// @ requires ctx != nil
// @ requires forall j int :: { &paths[j] } 0 <= j && j < len(paths) ==> acc(&paths[j], _)
func PrepareStorage(ctx context.Context, root string, paths []string) (err error) {
	// @ share err
	if len(paths) == 0 {
		return nil
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return err
	}
	opened, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer closeInto(&err, opened)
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
	// @ invariant acc(&err)
	// @ invariant forall j int :: { &paths[j] } 0 <= j && j < len(paths) ==> acc(&paths[j], _)
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		name, err := relative(root, path)
		if err != nil {
			return err
		}
		if err := prepareStorageDir(opened, name, gid); err != nil && strict {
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
	// The mode comes last: it marks a directory that is ready.
	if gid >= 0 {
		if err := root.Chown(relative, 0, gid); err != nil {
			return err
		}
	}
	return root.Chmod(relative, 0o750) // #nosec G302 -- service storage is shared with nas-operations.
}
