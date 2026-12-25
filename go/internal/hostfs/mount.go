package hostfs

import (
	"errors"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// ReserveMountPoint makes p an empty directory that only root can write to, so
// that nothing stores data there while the file system is missing. The parent
// must exist. A directory with files is an error, because the mount would hide
// them. mounted reports that a file system is there already.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() || p.IsRoot() ==> err != nil
func ReserveMountPoint(p syspath.Abs, uid, gid int) (mounted bool, err error) {
	parent, err := openParent(p)
	if err != nil {
		return false, err
	}
	err = unix.Unlinkat(parent, p.Base(), unix.AT_REMOVEDIR)
	_ = unix.Close(parent)
	if errors.Is(err, unix.EBUSY) {
		return true, nil
	}
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return false, err
	}
	return false, MkdirExisting(p, uid, gid, 0o555)
}

// MountZFS mounts a dataset on the directory p. The mount goes to an open
// descriptor, so a service that owns the parent cannot redirect it.
//
// @ requires p.ZeroOrClean()
// @ ensures p.IsZero() ==> err != nil
func MountZFS(dataset string, p syspath.Abs) (err error) {
	target, err := openDir(p, false)
	if err != nil {
		return err
	}
	defer unix.Close(target)
	// @ assert unix.OpenFlags(target) == requiredDirectoryFlags
	return unix.Mount(dataset, "/proc/self/fd/"+strconv.Itoa(target), "zfs", unix.MS_NOSUID|unix.MS_NODEV, "")
}
