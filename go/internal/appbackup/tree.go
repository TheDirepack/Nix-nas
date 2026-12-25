package appbackup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// preparedPath is a directory or file that the backup reads at Source and
// stores as Target. They differ for a snapshot, so that Restic finds the same
// path in every backup.
type preparedPath struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

// treeSize bounds the file system that holds only directories and links.
const treeSize = "size=16m,mode=0700"

const maxTreeLinks = 40

// sourceTree shows everything that one backup reads below one directory, at the
// paths of the running system and read-only.
type sourceTree struct {
	root int
	// mounted maps each target to its source.
	mounted map[string]string
}

// BuildTree mounts a new tree at root. It holds paths and what backup-prepare
// listed. A path that cannot be shown is returned as an error; the others are
// still there.
func BuildTree(root, prepared string, paths []string, missing func(path string)) (err error) {
	entries, err := readPrepared(prepared)
	if err != nil {
		return err
	}
	if err := RemoveTree(root); err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	// The mounts have to reach the namespace of the backup, which runs already.
	// So the tree keeps the propagation of its parent.
	if err := unix.Mount("nas-backup-tree", root, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, treeSize); err != nil {
		return fmt.Errorf("unable to mount %s: %w", root, err)
	}
	directory, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Close(directory)) }()
	tree := &sourceTree{root: directory, mounted: map[string]string{}}

	var failures []error
	resolved := make([]preparedPath, 0, len(paths)+len(entries))
	for _, name := range paths {
		if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
			missing(name)
			continue
		}
		target, err := tree.follow(name)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
			continue
		}
		resolved = append(resolved, preparedPath{Source: target, Target: target})
	}
	for _, entry := range entries {
		target, err := tree.follow(entry.Target)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", entry.Target, err))
			continue
		}
		if entry.Source == entry.Target {
			entry.Source = target
		}
		resolved = append(resolved, preparedPath{Source: entry.Source, Target: target})
	}
	// A parent comes first, or its mount would hide the child.
	slices.SortStableFunc(resolved, func(a, b preparedPath) int { return strings.Compare(a.Target, b.Target) })
	for _, entry := range resolved {
		if err := tree.show(entry); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", entry.Target, err))
		}
	}
	failures = append(failures, unix.MountSetattr(directory, "", unix.AT_EMPTY_PATH, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}))
	return errors.Join(failures...)
}

func readPrepared(name string) ([]preparedPath, error) {
	if name == "" {
		return nil, nil
	}
	raw, err := statefile.Read(name, false)
	if err != nil || raw == nil {
		return nil, err
	}
	var entries []preparedPath
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("the list of prepared paths is invalid: %w", err)
	}
	for _, entry := range entries {
		for _, value := range []string{entry.Source, entry.Target} {
			if _, err := syspath.NewAbs(value); err != nil {
				return nil, fmt.Errorf("the list of prepared paths is invalid: %w", err)
			}
		}
	}
	return entries, nil
}

// RemoveTree detaches the tree and everything in it. The data itself stays: a
// tree is never deleted, only unmounted.
func RemoveTree(root string) error {
	for {
		err := unix.Unmount(root, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW)
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
			break
		}
		if err != nil {
			return fmt.Errorf("unable to unmount %s: %w", root, err)
		}
	}
	// Remove refuses a directory that is not empty.
	if err := os.Remove(root); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// follow resolves the links of a path as the running system does and repeats
// each one in the tree, because Restic stores a link as a link.
func (tree *sourceTree) follow(name string) (string, error) {
	pending := strings.Split(name, "/")
	current := "/"
	for links := 0; len(pending) != 0; {
		component := pending[0]
		pending = pending[1:]
		if component == "" || component == "." {
			continue
		}
		candidate := path.Join(current, component)
		info, err := os.Lstat(candidate)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			current = candidate
			continue
		}
		if links++; links > maxTreeLinks {
			return "", unix.ELOOP
		}
		target, err := os.Readlink(candidate)
		if err != nil {
			return "", err
		}
		if err := tree.link(candidate, target); err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			current = "/"
		}
		pending = append(strings.Split(target, "/"), pending...)
	}
	return current, nil
}

func (tree *sourceTree) link(name, target string) error {
	parent, err := tree.directory(path.Dir(name))
	if err != nil {
		return err
	}
	defer closeDescriptor(parent)
	err = unix.Symlinkat(target, parent, path.Base(name))
	if errors.Is(err, unix.EEXIST) {
		return nil
	}
	return err
}

// step opens one entry of a directory in the tree. A link is refused, because
// an application can write below its own directory and would then choose where
// root mounts something.
func step(parent int, name string, flags uint64) (int, error) {
	return unix.Openat2(parent, name, &unix.OpenHow{Flags: flags | unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
}

// directory opens a directory of the tree and makes the ones that no mount
// shows yet, with the owner and the mode of the running system.
func (tree *sourceTree) directory(name string) (int, error) {
	current, err := unix.FcntlInt(uintptr(tree.root), unix.F_DUPFD_CLOEXEC, 0) // #nosec G115 -- a descriptor is not negative
	if err != nil {
		return -1, err
	}
	present := ""
	for _, component := range strings.Split(strings.Trim(name, "/"), "/") {
		if component == "" {
			continue
		}
		present += "/" + component
		next, err := step(current, component, unix.O_DIRECTORY)
		if errors.Is(err, unix.ENOENT) {
			if err = copyDirectory(current, component, present); err == nil {
				next, err = step(current, component, unix.O_DIRECTORY)
			}
		}
		closeDescriptor(current)
		if err != nil {
			return -1, err
		}
		current = next
	}
	return current, nil
}

func copyDirectory(parent int, name, original string) error {
	var state unix.Stat_t
	if err := unix.Lstat(original, &state); err != nil {
		return err
	}
	if err := unix.Mkdirat(parent, name, 0o700); err != nil {
		return err
	}
	if err := unix.Fchownat(parent, name, int(state.Uid), int(state.Gid), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	return unix.Fchmodat(parent, name, state.Mode&0o7777, 0)
}

// covered says whether a live directory that is already in the tree shows the
// entry. The clone of a mount holds everything that is mounted below it.
func (tree *sourceTree) covered(entry preparedPath) bool {
	if entry.Source != entry.Target {
		return false
	}
	for above := entry.Target; ; above = path.Dir(above) {
		if source, ok := tree.mounted[above]; ok {
			return source == above
		}
		if above == "/" {
			return false
		}
	}
}

func (tree *sourceTree) show(entry preparedPath) error {
	if tree.covered(entry) {
		return nil
	}
	if source, ok := tree.mounted[entry.Target]; ok {
		if source == entry.Source {
			return nil
		}
		return fmt.Errorf("%s and %s are both the source of this path", source, entry.Source)
	}
	info, err := os.Lstat(entry.Source)
	if err != nil {
		return err
	}
	source := entry.Source
	if info.IsDir() {
		// The last component of a snapshot is mounted only when something enters it.
		source += "/."
	}
	from, err := unix.Open(source, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer closeDescriptor(from)
	clone, err := unix.OpenTree(from, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE|unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
	if err != nil {
		return fmt.Errorf("unable to clone the mount: %w", err)
	}
	defer closeDescriptor(clone)
	// Private, so that removing the tree never unmounts the original.
	if err := unix.MountSetattr(clone, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &unix.MountAttr{
		Attr_set:    unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC,
		Propagation: unix.MS_PRIVATE,
	}); err != nil {
		return fmt.Errorf("unable to make the mount read-only: %w", err)
	}
	place, err := tree.place(entry.Target, info.IsDir())
	if err != nil {
		return err
	}
	defer closeDescriptor(place)
	if err := unix.MoveMount(clone, "", place, "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH); err != nil {
		return fmt.Errorf("unable to mount into the tree: %w", err)
	}
	tree.mounted[entry.Target] = entry.Source
	return nil
}

func (tree *sourceTree) place(target string, directory bool) (int, error) {
	if directory {
		return tree.directory(target)
	}
	parent, err := tree.directory(path.Dir(target))
	if err != nil {
		return -1, err
	}
	defer closeDescriptor(parent)
	file, err := step(parent, path.Base(target), 0)
	if errors.Is(err, unix.ENOENT) {
		if err = unix.Mknodat(parent, path.Base(target), unix.S_IFREG|0o600, 0); err == nil {
			file, err = step(parent, path.Base(target), 0)
		}
	}
	return file, err
}

func closeDescriptor(descriptor int) { _ = unix.Close(descriptor) }
