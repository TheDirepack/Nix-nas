package appbackup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// MakeSibling creates the storage of a copied application. next names the same
// place as model, except for one part of the path, and of the dataset, which is
// the name of the application. What is there already stays: it belongs to an
// earlier application of the same name.
func (restore Restore) MakeSibling(ctx context.Context, model, next Place) error {
	parent, parts := differing(model.Path, next.Path)
	if len(parts) == 0 {
		return fmt.Errorf("%s is no place beside %s", next.Path, model.Path)
	}
	_, likes := differing(next.Path, model.Path)
	datasets, names := "", []string(nil)
	if next.Dataset != "" {
		datasets, names = differing(model.Dataset, next.Dataset)
		if strings.Join(names, "/") != strings.Join(parts, "/") {
			return fmt.Errorf("the dataset %s does not end like its path %s", next.Dataset, next.Path)
		}
	}
	// Nothing below this directory may lead out of it.
	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer root.Close()
	backend := openStorage(context.WithoutCancel(ctx), restore.StorageTools)
	for i := range parts {
		name, dataset, last := filepath.Join(parts[:i+1]...), "", i == len(parts)-1
		if len(names) != 0 {
			dataset = datasets + "/" + strings.Join(names[:i+1], "/")
		}
		info, err := root.Lstat(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil && !info.IsDir() {
			return fmt.Errorf("%s is no directory", filepath.Join(parent, name))
		}
		exists := err == nil
		if dataset != "" {
			present, err := backend.VolumePresent(dataset)
			if err != nil {
				return err
			}
			if present {
				continue
			}
			if exists {
				return fmt.Errorf("a new dataset at %s would hide the files that are there", filepath.Join(parent, name))
			}
			var settings []string
			if last {
				if settings, err = backend.VolumeSettings(model.Dataset); err != nil {
					return err
				}
			}
			if err := backend.CreateVolume(dataset, filepath.Join(parent, name), settings); err != nil {
				return err
			}
		} else if exists {
			continue
		} else if err := root.Mkdir(name, 0o700); err != nil {
			return err
		}
		if err := copyOwner(root, name, filepath.Join(parent, filepath.Join(likes[:i+1]...))); err != nil {
			return err
		}
	}
	return nil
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
