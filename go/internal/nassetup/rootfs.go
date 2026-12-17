package nassetup

import (
	"errors"
	"fmt"
	"io"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// rootFS is the set of privileged filesystem changes inside directories that
// a less-privileged service owns. Every implementation walks the path with
// O_NOFOLLOW, so a symlink planted by that service is refused instead of
// being chowned, chmodded or emptied as root.
type rootFS interface {
	// MkdirOwned creates or adopts a directory; an existing non-directory or
	// symlink is an error.
	MkdirOwned(path, owner, group string, mode uint32) error
	// Chown changes the owner of a directory or regular file, keeping its mode.
	Chown(path, owner, group string) error
	// ClearDir removes everything below a directory but not the directory.
	// A missing directory is not an error.
	ClearDir(path string) error
}

// hostRootFS runs in-process as root and re-executes nas-setup through sudo
// when the setup operator is the unprivileged local administrator.
type hostRootFS struct{ s *Setup }

func (h hostRootFS) MkdirOwned(path, owner, group string, mode uint32) error {
	if h.s.Euid() == 0 {
		return mkdirOwned(path, owner, group, mode)
	}
	_, err := h.s.runRoot([]string{"nas-setup", "root-fs", "mkdir", "--owner", owner, "--group", group, "--mode", strconv.FormatUint(uint64(mode), 8), path}, RunOpts{})
	return err
}

func (h hostRootFS) Chown(path, owner, group string) error {
	if h.s.Euid() == 0 {
		return chownNoFollow(path, owner, group)
	}
	_, err := h.s.runRoot([]string{"nas-setup", "root-fs", "chown", "--owner", owner, "--group", group, path}, RunOpts{})
	return err
}

func (h hostRootFS) ClearDir(path string) error {
	if h.s.Euid() == 0 {
		return clearDir(path)
	}
	_, err := h.s.runRoot([]string{"nas-setup", "root-fs", "clear", path}, RunOpts{})
	return err
}

func accountIDs(owner, group string) (uid, gid int, err error) {
	user, err := syspath.NewAccount(owner)
	if err != nil {
		return 0, 0, err
	}
	grp, err := syspath.NewAccount(group)
	if err != nil {
		return 0, 0, err
	}
	if uid, err = hostfs.UserID(user); err != nil {
		return 0, 0, err
	}
	gid, err = hostfs.GroupID(grp)
	return uid, gid, err
}

func mkdirOwned(path, owner, group string, mode uint32) error {
	abs, err := syspath.NewAbs(path)
	if err != nil {
		return err
	}
	uid, gid, err := accountIDs(owner, group)
	if err != nil {
		return err
	}
	return hostfs.Mkdir(abs, uid, gid, mode)
}

func chownNoFollow(path, owner, group string) error {
	abs, err := syspath.NewAbs(path)
	if err != nil {
		return err
	}
	uid, gid, err := accountIDs(owner, group)
	if err != nil {
		return err
	}
	st, err := hostfs.Lstat(abs)
	if err != nil {
		return err
	}
	mode := st.Mode & 0o7777
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		return hostfs.MkdirExisting(abs, uid, gid, mode)
	case unix.S_IFREG:
		return hostfs.RestoreFileMetadata(abs, uid, gid, mode)
	}
	return unix.EINVAL
}

func clearDir(path string) error {
	abs, err := syspath.NewAbs(path)
	if err != nil {
		return err
	}
	if abs.IsRoot() {
		return unix.EINVAL
	}
	root, err := hostfs.OpenRoot(abs)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := root.RemoveAll(entry.Name()); err != nil {
			return err
		}
	}
	return nil
}

// rootFSCommand is the hidden privileged helper behind hostRootFS.
func (s *Setup) rootFSCommand(args []string, stderr io.Writer) error {
	if s.Euid() != 0 {
		return setupErrorf("root-fs requires root")
	}
	if len(args) == 0 {
		return &usageError{"root-fs requires an operation"}
	}
	operation, rest := args[0], args[1:]
	fs := newFlagSet("root-fs "+operation, stderr)
	owner := fs.String("owner", "", "")
	group := fs.String("group", "", "")
	mode := fs.String("mode", "", "")
	positional, err := parseFlags(fs, rest, 1)
	if err != nil {
		return err
	}
	switch operation {
	case "mkdir":
		bits, err := strconv.ParseUint(*mode, 8, 16)
		if err != nil || bits > 0o7777 {
			return &usageError{"--mode must be octal permission bits"}
		}
		return mkdirOwned(positional[0], *owner, *group, uint32(bits))
	case "chown":
		return chownNoFollow(positional[0], *owner, *group)
	case "clear":
		return clearDir(positional[0])
	}
	return &usageError{fmt.Sprintf("root-fs: unknown operation %q", operation)}
}
