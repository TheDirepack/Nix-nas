// Package diskid reads the identity that binds a device path to the disk
// behind it.
package diskid

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// SysBlock lists every block device by its number.
const SysBlock = "/sys/dev/block"

// Number is a device number as the kernel and lsblk write it.
func Number(number uint64) string {
	return fmt.Sprintf("%d:%d", unix.Major(number), unix.Minor(number))
}

func readTrimmed(path string) (string, error) {
	// #nosec G304 -- reads kernel device metadata selected by the storage inventory.
	raw, err := os.ReadFile(path)
	return strings.TrimSpace(string(raw)), err
}

// Read returns the identity of the device with the given number, which was
// opened or inspected as path. root is SysBlock except in tests.
func Read(root, path, number string) (setuprule.DeviceIdentity, error) {
	sysPath, err := filepath.EvalSymlinks(filepath.Join(root, number))
	if err != nil {
		return setuprule.DeviceIdentity{}, err
	}
	start, disk := "", sysPath
	if _, err := os.Stat(filepath.Join(sysPath, "partition")); err == nil {
		if start, err = readTrimmed(filepath.Join(sysPath, "start")); err != nil {
			return setuprule.DeviceIdentity{}, err
		}
		disk = filepath.Dir(sysPath)
	}
	diskSeq, err := readTrimmed(filepath.Join(disk, "diskseq"))
	if err != nil {
		return setuprule.DeviceIdentity{}, err
	}
	size, err := readTrimmed(filepath.Join(sysPath, "size"))
	if err != nil {
		return setuprule.DeviceIdentity{}, err
	}
	return setuprule.DeviceIdentity{
		Path: path, MajorMinor: number, SysPath: sysPath,
		DiskSeq: diskSeq, Start: start, Size: size,
	}, nil
}
