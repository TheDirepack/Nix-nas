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

func readFile(path string) (File, error) {
	fd, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- caller supplies a rendered projection path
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

func prepare(file File) (string, error) {
	dir := filepath.Dir(file.Path)
	// #nosec G301 -- keep inherited umask for projection parents
	if err := os.MkdirAll(dir, 0777); err != nil {
		return "", err
	}
	staged, err := os.CreateTemp(dir, "."+filepath.Base(file.Path)+".")
	if err != nil {
		return "", err
	}
	if err := writeStaged(staged, file); err != nil {
		return "", errors.Join(err, os.Remove(staged.Name()))
	}
	return staged.Name(), nil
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

func backupLink(path string) (string, error) {
	staged, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".")
	if err != nil {
		return "", err
	}
	if err := errors.Join(staged.Close(), os.Remove(staged.Name())); err != nil {
		return "", err
	}
	// link(2) preserves the symlink itself, including a dangling destination.
	if err := os.Link(path, staged.Name()); err != nil {
		return "", err
	}
	return staged.Name(), nil
}

func syncDir(dir string) error {
	fd, err := os.Open(dir) // #nosec G304 -- sync the parent of a rendered projection
	if err != nil {
		return err
	}
	return errors.Join(fd.Sync(), fd.Close())
}

func PrepareStorage(ctx context.Context, paths []string) error {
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
	}
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := prepareStorageDir(path, gid); err != nil && strict {
			return fmt.Errorf("unable to prepare service storage directory %s: %w", path, err)
		}
	}
	return nil
}

func prepareStorageDir(path string, gid int) error {
	// #nosec G301 -- keep inherited umask for intermediate storage parents
	if err := os.MkdirAll(path, 0777); err != nil {
		return err
	}
	if err := os.Chmod(path, 0750); err != nil { // #nosec G302 -- service storage is shared with nas-operations.
		return err
	}
	if gid >= 0 {
		return os.Chown(path, 0, gid)
	}
	return nil
}
