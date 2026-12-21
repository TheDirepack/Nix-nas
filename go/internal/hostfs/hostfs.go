// Package hostfs provides descriptor-relative operations for appliance paths.
package hostfs

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const directoryFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// Keep the verified flag requirement independent of the arguments to Open and Openat.
const requiredDirectoryFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// openDir traverses each path component without following symlinks.
//
// @ requires p.ZeroOrClean()
// @ ensures err == nil ==> !p.IsZero() && res >= 0 && unix.Fd(res) && unix.OpenFlags(res) == requiredDirectoryFlags
// @ ensures err != nil ==> res == -1
// @ ensures p.IsZero() ==> err != nil
func openDir(p syspath.Abs, create bool) (res int, err error) {
	// @ syspath.ErrorsNonNil()
	if p.IsZero() {
		return -1, syspath.ErrNotAbsolute
	}
	fd, err := unix.Open("/", directoryFlags, 0)
	if err != nil {
		return -1, err
	}
	size := len(p.String())
	// @ assert reveal syspath.CleanSpec(p.String())
	// @ invariant p.IsClean() && size == len(p.String()) && 0 < at
	// @ invariant at < size ==> p.String()[at-1] == '/'
	// @ invariant fd >= 0 && unix.Fd(fd) && unix.OpenFlags(fd) == requiredDirectoryFlags
	for at := 1; at < size; {
		name, next := p.Component(at)
		// @ assert name.IsValid()
		part := name.String()
		child, err := unix.Openat(fd, part, directoryFlags, 0)
		if create && errors.Is(err, unix.ENOENT) {
			mode := uint32(0o755)
			if next == size {
				mode = 0o700
			}
			err = unix.Mkdirat(fd, part, mode)
			if err == nil || errors.Is(err, unix.EEXIST) {
				child, err = unix.Openat(fd, part, directoryFlags, 0)
			}
		}
		_ = unix.Close(fd)
		if err != nil {
			return -1, &os.PathError{Op: "open directory", Path: p.String(), Err: err}
		}
		fd = child
		at = next + 1
	}
	return fd, nil
}

// @ requires p.ZeroOrClean()
// @ ensures err == nil ==> !p.IsZero() && !p.IsRoot() && res >= 0 && unix.Fd(res) && unix.OpenFlags(res) == requiredDirectoryFlags
// @ ensures err != nil ==> res == -1
func openParent(p syspath.Abs) (res int, err error) {
	if p.IsZero() || p.IsRoot() {
		return -1, unix.EINVAL
	}
	return openDir(p.Dir(), false)
}

// CheckDir requires a directory that is reached through no symlink.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() ==> err != nil
func CheckDir(p syspath.Abs) (err error) {
	fd, err := openDir(p, false)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// Mkdir sets ownership and permissions through a directory descriptor without following symlinks.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() || p.IsRoot() ==> err != nil
func Mkdir(p syspath.Abs, uid, gid int, mode uint32) (err error) {
	if p.IsZero() || p.IsRoot() {
		return unix.EINVAL
	}
	fd, err := openDir(p, true)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	dir, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	// @ assert unix.OpenFlags(fd) == requiredDirectoryFlags && unix.OpenFlags(dir) == unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC
	if err := unix.Fchown(dir, uid, gid); err != nil {
		return err
	}
	return unix.Fchmod(dir, mode)
}

// MkdirExisting creates p inside a parent that already exists, or adopts the
// directory that is there, and sets its ownership and permissions. No
// component, including p itself, may be a symlink.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() || p.IsRoot() ==> err != nil
func MkdirExisting(p syspath.Abs, uid, gid int, mode uint32) (err error) {
	parent, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	name := p.Base()
	if err := unix.Mkdirat(parent, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	dir, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	// @ assert unix.OpenFlags(parent) == requiredDirectoryFlags && unix.OpenFlags(dir) == unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC
	if err := unix.Fchown(dir, uid, gid); err != nil {
		return err
	}
	return unix.Fchmod(dir, mode)
}

// Lstat reads metadata for the directory entry itself without following symlinks.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() || p.IsRoot() ==> err != nil
func Lstat(p syspath.Abs) (res unix.Stat_t, err error) {
	var st /*@@@*/ unix.Stat_t
	fd, err := openParent(p)
	if err != nil {
		return st, err
	}
	defer unix.Close(fd)
	// @ assert unix.OpenFlags(fd) == requiredDirectoryFlags
	err = unix.Fstatat(fd, p.Base(), &st, unix.AT_SYMLINK_NOFOLLOW)
	return st, err
}

// RemoveAll removes the selected tree through its confined parent directory.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() || p.IsRoot() ==> err != nil
func RemoveAll(p syspath.Abs) (err error) {
	if p.IsZero() || p.IsRoot() {
		return unix.EINVAL
	}
	fd, err := openParent(p)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	// os.Root owns a descriptor to the same directory during recursive removal.
	root, err := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return err
	}
	defer root.Close()
	return root.RemoveAll(p.Base())
}

// MoveNoReplace atomically moves a transaction entry into an empty name.
//
// @ requires src.ZeroOrClean() && dst.ZeroOrClean()
// @ ensures err == nil ==> unix.NonReplacing()
func MoveNoReplace(src, dst syspath.Abs) (err error) { return move(src, dst, nil) }

// MoveDatabase may fall back to preserving a regular file by hard link on
// filesystems without RENAME_NOREPLACE. The setup coordinator owns serialization.
//
// @ requires src.ZeroOrClean() && dst.ZeroOrClean()
// @ ensures err == nil ==> unix.NonReplacing()
func MoveDatabase(src, dst syspath.Abs, diagnostics io.Writer) (err error) {
	if diagnostics == nil {
		diagnostics = io.Discard
	}
	return move(src, dst, diagnostics)
}

// @ requires src.ZeroOrClean() && dst.ZeroOrClean()
// @ ensures err == nil ==> unix.NonReplacing()
func move(src, dst syspath.Abs, diagnostics io.Writer) (err error) {
	if dst.IsZero() || dst.IsRoot() {
		return unix.EINVAL
	}
	from, err := openParent(src)
	if err != nil {
		return err
	}
	defer unix.Close(from)
	to := from
	if src.Dir() != dst.Dir() {
		to, err = openParent(dst)
		if err != nil {
			return err
		}
		defer unix.Close(to)
	}
	oldName, newName := src.Base(), dst.Base()
	if diagnostics != nil {
		var st /*@@@*/ unix.Stat_t
		if err := unix.Fstatat(from, oldName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return unix.EINVAL
		}
		// @ assert st.Mode&unix.S_IFMT == unix.S_IFREG
	}
	err = unix.Renameat2(from, oldName, to, newName, unix.RENAME_NOREPLACE)
	if diagnostics == nil || !(errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS)) {
		return err
	}
	// @ assert diagnostics != nil
	fmt.Fprintln(diagnostics, "nas-setup: atomic rename unavailable; preserving the previous database by hard link.")
	return linkThenUnlink(from, oldName, to, newName)
}

// @ ensures err == nil ==> unix.NonReplacing()
func linkThenUnlink(from int, oldName string, to int, newName string) (err error) {
	var initial /*@@@*/, after /*@@@*/, saved /*@@@*/ unix.Stat_t
	if err := unix.Fstatat(from, oldName, &initial, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if initial.Mode&unix.S_IFMT != unix.S_IFREG {
		return unix.EINVAL
	}
	if err := unix.Linkat(from, oldName, to, newName, 0); err != nil {
		return err
	}
	if err := unix.Fstatat(from, oldName, &after, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if err := unix.Fstatat(to, newName, &saved, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if initial.Ino != after.Ino || initial.Dev != after.Dev || initial.Ino != saved.Ino || initial.Dev != saved.Dev {
		return errors.New("database changed during move-aside; inspect both names")
	}
	// @ assert initial.Mode&unix.S_IFMT == unix.S_IFREG
	// @ assert initial.Ino == after.Ino && initial.Dev == after.Dev && initial.Ino == saved.Ino && initial.Dev == saved.Dev
	return unix.Unlinkat(from, oldName, 0)
}

// OpenRoot opens the directory for subsequent relative filesystem operations.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() ==> err != nil
func OpenRoot(p syspath.Abs) (res *os.Root, err error) {
	fd, err := openDir(p, false)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", fd))
}

// Unlink removes the selected entry without following it.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() || p.IsRoot() ==> err != nil
func Unlink(p syspath.Abs) (err error) {
	if p.IsZero() || p.IsRoot() {
		return unix.EINVAL
	}
	fd, err := openParent(p)
	if err == nil {
		defer unix.Close(fd)
		err = unix.Unlinkat(fd, p.Base(), 0)
	}
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// ReplaceSymlink publishes the replacement link through its parent directory.
//
// @ requires target.ZeroOrClean() && path.ZeroOrClean()
// @ ensures path.IsZero() || path.IsRoot() ==> err != nil
func ReplaceSymlink(target, path syspath.Abs) (err error) {
	fd, err := openParent(path)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	tmp := ".link-" + rand.Text()
	if err := unix.Symlinkat(target.String(), fd, tmp); err != nil {
		return err
	}
	defer unix.Unlinkat(fd, tmp, 0)
	return unix.Renameat(fd, tmp, fd, path.Base())
}

// RestoreFileMetadata restores the owner and mode while holding a descriptor to the file.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() || p.IsRoot() ==> err != nil
func RestoreFileMetadata(p syspath.Abs, uid, gid int, mode uint32) (err error) {
	parent, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	fd, err := unix.Openat(parent, p.Base(), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st /*@@@*/ unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return unix.EINVAL
	}
	// @ assert unix.OpenFlags(parent) == requiredDirectoryFlags
	// @ assert unix.OpenFlags(fd) == unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC
	// @ assert st.Mode&unix.S_IFMT == unix.S_IFREG
	if err := unix.Fchown(fd, uid, gid); err != nil {
		return err
	}
	return unix.Fchmod(fd, mode)
}

func UserID(name syspath.Account) (int, error) {
	if name.String() == "root" {
		return 0, nil
	}
	u, err := user.Lookup(name.String())
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Uid)
}

func GroupID(name syspath.Account) (int, error) {
	if name.String() == "root" {
		return 0, nil
	}
	g, err := user.LookupGroup(name.String())
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}
