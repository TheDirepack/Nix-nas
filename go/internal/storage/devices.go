package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// SysBlockRoot is where the kernel lists block devices by number.
const SysBlockRoot = "/sys/dev/block"

// ReadZones reads the zone model that the kernel reports for the device number,
// such as 8:16. A partition has the model of its disk.
func ReadZones(root, majorMinor string) (storageplanrule.Zones, error) {
	dir, err := filepath.EvalSymlinks(filepath.Join(root, majorMinor))
	if err != nil {
		return storageplanrule.ZonesUnknown, err
	}
	if _, err := os.Stat(filepath.Join(dir, "partition")); err == nil {
		dir = filepath.Dir(dir)
	}
	zoned, err := readAttribute(dir, "queue/zoned")
	return storageplanrule.ParseZones(zoned), err
}

var errNotBlock = errors.New("not a block device")

// DeviceNumber is the number of the block device at path.
func DeviceNumber(path string) (string, error) {
	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		return "", &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFBLK {
		return "", &fs.PathError{Op: "stat", Path: path, Err: errNotBlock}
	}
	return FormatNumber(stat.Rdev), nil
}

// FormatNumber writes a device number as the kernel and lsblk do, such as 8:16.
func FormatNumber(number uint64) string {
	return fmt.Sprintf("%d:%d", unix.Major(number), unix.Minor(number))
}

// ReadIdentity binds path to the disk with this device number, which the caller
// found behind path.
func ReadIdentity(root, path, majorMinor string) (setuprule.DeviceIdentity, error) {
	dir, err := filepath.EvalSymlinks(filepath.Join(root, majorMinor))
	if err != nil {
		return setuprule.DeviceIdentity{}, err
	}
	start, disk := "", dir
	if _, err := os.Stat(filepath.Join(dir, "partition")); err == nil {
		if start, err = readAttribute(dir, "start"); err != nil {
			return setuprule.DeviceIdentity{}, err
		}
		disk = filepath.Dir(dir)
	}
	diskSeq, err := readAttribute(disk, "diskseq")
	if err != nil {
		return setuprule.DeviceIdentity{}, err
	}
	size, err := readAttribute(dir, "size")
	if err != nil {
		return setuprule.DeviceIdentity{}, err
	}
	return setuprule.DeviceIdentity{
		Path: path, MajorMinor: majorMinor, SysPath: dir, DiskSeq: diskSeq, Start: start, Size: size,
	}, nil
}

func readAttribute(dir, name string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- kernel metadata of a block device.
	return strings.TrimSpace(string(raw)), err
}

// Explain says why the backend refuses a disk, or is empty.
func Explain(verdict storageplanrule.PoolVerdict) string {
	switch verdict {
	case storageplanrule.PoolAllowed:
		return ""
	case storageplanrule.BackendUnknown:
		return "this version does not know the storage backend"
	case storageplanrule.LayoutRefused:
		return "the layout does not fit the backend or number of disks"
	case storageplanrule.LayoutUnsafe:
		return "Btrfs RAID5 and RAID6 are unsafe because of the write hole and are refused"
	case storageplanrule.DiskHostManaged:
		return "it is a host-managed SMR disk, which this storage backend cannot write to"
	case storageplanrule.DiskZonesUnknown:
		return "the kernel does not say whether it is an SMR disk"
	case storageplanrule.SizesDiffer:
		return "its size differs by more than 16 MiB from another disk; a ZFS mirror or RAIDZ needs disks of the same size"
	case storageplanrule.PoolBusy:
		return "the pool still copies data to another new disk; wait until that is finished"
	case storageplanrule.DiskTooSmall:
		return "it is smaller than the disks that it would join"
	case storageplanrule.GroupDegraded:
		return "a disk of this group does not work; replace it first"
	case storageplanrule.WeakerThanPool:
		return "the new group would survive fewer failed disks than the pool does now, and the pool is lost with any of its groups"
	}
	return "it cannot be used"
}
