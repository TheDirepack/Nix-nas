package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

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
	// #nosec G304 -- kernel metadata of a block device.
	raw, err := os.ReadFile(filepath.Join(dir, "queue", "zoned"))
	return storageplanrule.ParseZones(strings.TrimSpace(string(raw))), err
}

// DeviceNumber is the number of the block device at path.
func DeviceNumber(path string) (string, error) {
	var stat unix.Stat_t
	if err := unix.Stat(path, &stat); err != nil {
		return "", &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFBLK {
		return "", &fs.PathError{Op: "stat", Path: path, Err: errors.New("not a block device")}
	}
	return fmt.Sprintf("%d:%d", unix.Major(stat.Rdev), unix.Minor(stat.Rdev)), nil
}

// Explain says why the backend refuses a disk, or is empty.
func Explain(verdict storageplanrule.PoolVerdict) string {
	switch verdict {
	case storageplanrule.PoolAllowed:
		return ""
	case storageplanrule.BackendUnknown:
		return "this version does not know the storage backend"
	case storageplanrule.LayoutRefused:
		return "the layout does not fit the number of disks"
	case storageplanrule.DiskHostManaged:
		return "it is a host-managed SMR disk, which ZFS cannot write to"
	case storageplanrule.DiskZonesUnknown:
		return "the kernel does not say whether it is an SMR disk"
	case storageplanrule.SizesDiffer:
		return "its size differs by more than 16 MiB from another disk; a ZFS mirror or RAIDZ needs disks of the same size"
	}
	return "it cannot be used"
}
