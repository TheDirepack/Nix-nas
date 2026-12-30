package appbackup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/storage"
)

// MakeSibling creates the storage of a copied application. next names the same
// place as model, except for one part of the path, and of the dataset, which is
// the name of the application. What is there already stays: it belongs to an
// earlier application of the same name. When non-nil, finish closes the
// directory handle and can remove empty directories and volumes made here.
func (restore Restore) MakeSibling(ctx context.Context, model, next Place) (finish func(rollback bool) error, err error) {
	parent, parts := differing(model.Path, next.Path)
	if len(parts) == 0 {
		return finish, fmt.Errorf("%s is no place beside %s", next.Path, model.Path)
	}
	_, likes := differing(next.Path, model.Path)
	datasets, names := "", []string(nil)
	if next.Dataset != "" {
		datasets, names = differing(model.Dataset, next.Dataset)
		if strings.Join(names, "/") != strings.Join(parts, "/") {
			return finish, fmt.Errorf("the dataset %s does not end like its path %s", next.Dataset, next.Path)
		}
	}
	// Nothing below this directory may lead out of it.
	root, err := os.OpenRoot(parent)
	if err != nil {
		return finish, err
	}

	backend := openStorage(context.WithoutCancel(ctx), restore.StorageTools)
	type createdSibling struct {
		name, dataset string
		info          fs.FileInfo
	}
	var created []createdSibling
	finish = func(rollback bool) (err error) {
		defer func() { err = errors.Join(err, root.Close()) }()
		if !rollback {
			return nil
		}
		for _, entry := range slices.Backward(created) {
			info, inspect := root.Lstat(entry.name)
			switch {
			case errors.Is(inspect, fs.ErrNotExist):
				continue
			case inspect != nil:
				err = errors.Join(err, inspect)
			case !os.SameFile(entry.info, info):
				err = errors.Join(err, fmt.Errorf("%s changed while it was being created", entry.name))
			case entry.dataset == "":
				err = errors.Join(err, root.Remove(entry.name))
			default:
				err = errors.Join(err, removeSiblingVolume(root, entry.name, entry.dataset, backend))
			}
		}
		return err
	}
	for i := range parts {
		name, dataset, last := filepath.Join(parts[:i+1]...), "", i == len(parts)-1
		if len(names) != 0 {
			dataset = datasets + "/" + strings.Join(names[:i+1], "/")
		}
		info, err := root.Lstat(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return finish, err
		}
		if err == nil && !info.IsDir() {
			return finish, fmt.Errorf("%s is no directory", filepath.Join(parent, name))
		}
		exists := err == nil
		if dataset != "" {
			present, err := backend.VolumePresent(dataset)
			if err != nil {
				return finish, err
			}
			if present {
				continue
			}
			if exists {
				return finish, fmt.Errorf("a new dataset at %s would hide the files that are there", filepath.Join(parent, name))
			}
			var settings []string
			if last {
				if settings, err = backend.VolumeSettings(model.Dataset); err != nil {
					return finish, err
				}
			}
			if err := backend.CreateVolume(dataset, filepath.Join(parent, name), settings); err != nil {
				return finish, err
			}
		} else if exists {
			continue
		} else if err := root.Mkdir(name, 0o700); err != nil {
			return finish, err
		}
		info, err = root.Lstat(name)
		if err != nil {
			return finish, err
		}
		created = append(created, createdSibling{name, dataset, info})
		if err := copyOwner(root, name, filepath.Join(parent, filepath.Join(likes[:i+1]...))); err != nil {
			return finish, err
		}
	}
	return finish, nil
}

func removeSiblingVolume(root *os.Root, name, dataset string, backend storage.Backend) error {
	mountpoint, err := backend.Mountpoint(dataset)
	if err != nil {
		return err
	}
	if mountpoint != filepath.Join(root.Name(), name) {
		return fmt.Errorf("the mountpoint of newly created volume %s changed", dataset)
	}
	folder, err := root.Open(name)
	if err != nil {
		return err
	}
	_, readErr := folder.ReadDir(1)
	if err := folder.Close(); err != nil {
		return err
	}
	if !errors.Is(readErr, io.EOF) {
		if readErr != nil {
			return readErr
		}
		return fmt.Errorf("newly created volume %s is no longer empty", dataset)
	}
	return backend.DestroyVolumeOnly(dataset)
}

// copyOwner gives a new directory the owner and the mode of another one. A
// template that never ran has no directory yet.
func copyOwner(root *os.Root, name, like string) error {
	mode, uid, gid := fs.FileMode(0o755), 0, 0
	info, err := os.Stat(like)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if stat, ok := fileOwner(info); err == nil && ok {
		mode, uid, gid = info.Mode()&(fs.ModePerm|fs.ModeSetgid|fs.ModeSticky), int(stat.Uid), int(stat.Gid)
	} else if os.Geteuid() != 0 {
		return root.Chmod(name, mode)
	}
	return errors.Join(root.Chown(name, uid, gid), root.Chmod(name, mode))
}

func fileOwner(info fs.FileInfo) (*syscall.Stat_t, bool) {
	if info == nil {
		return nil, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return stat, ok
}

// differing splits next behind what it shares with model. It returns no parts
// unless exactly one part differs.
func differing(model, next string) (shared string, parts []string) {
	have, want := strings.Split(model, "/"), strings.Split(next, "/")
	if len(have) != len(want) {
		return "", nil
	}
	first, count := 0, 0
	for i := range want {
		if have[i] != want[i] {
			if count == 0 {
				first = i
			}
			count++
		}
	}
	if count != 1 || first == 0 || want[first] == "" || want[first] == ".." {
		return "", nil
	}
	return strings.Join(want[:first], "/"), want[first:]
}
