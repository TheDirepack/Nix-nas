// Package diskcheck proves that a disk is still the one that an administrator
// confirmed, and that nothing uses it, right before its contents are destroyed.
package diskcheck

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type device = setuprule.DeviceIdentity

/*@
// Readable is shared, read-only access to a device list.
pred Readable(disks []device) {
	forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> acc(&disks[i], _)
}

// diskChecked is evidence that disk was unclaimed, writable, conventional and
// unchanged.
pred diskChecked(disk device)

// attest is the only source of that evidence.
ghost
requires acc(unix.Fd(fd), 1/4) && unix.OpenFlags(fd) == unix.O_RDONLY|unix.O_EXCL|unix.O_NONBLOCK|unix.O_CLOEXEC
requires unix.FileType(fd) == unix.S_IFBLK
requires observed.MajorMinor == numberSpec(unix.FileDevice(fd))
requires writable && observed == disk && zones == storageplanrule.Conventional
ensures acc(unix.Fd(fd), 1/4) && diskChecked(disk)
decreases
func attest(fd int, writable bool, zones storageplanrule.Zones, observed, disk device)

ghost
decreases
pure func numberSpec(number uint64) string {
	return strconv.ItoaSpec(int(unix.Major(number))) + ":" + strconv.ItoaSpec(int(unix.Minor(number)))
}

ghost
requires acc(Readable(disks), _) && 0 <= i && i < len(disks)
decreases
pure func diskAt(disks []device, i int) device {
	return unfolding acc(Readable(disks), _) in disks[i]
}

// CheckedUpTo holds the evidence for the first n disks.
pred CheckedUpTo(disks []device, n int) {
	acc(Readable(disks), _) && 0 <= n && n <= len(disks) &&
	(0 < n ==> CheckedUpTo(disks, n-1) && diskChecked(diskAt(disks, n-1)))
}
@*/

// Verify rechecks every device against its reviewed identity, and that the
// backend can use it.
//
// @ requires acc(Readable(disks), _)
// @ ensures acc(Readable(disks), _)
// @ ensures err == nil ==> CheckedUpTo(disks, len(disks))
func Verify(backend storageplanrule.Backend, disks []device) (err error) {
	// @ fold CheckedUpTo(disks, 0)
	// @ invariant acc(Readable(disks), _)
	// @ invariant 0 <= i && i <= len(disks)
	// @ invariant CheckedUpTo(disks, i)
	// @ decreases len(disks) - i
	for i := 0; i < len(disks); i++ {
		// @ ghost expected := diskAt(disks, i)
		// @ unfold acc(Readable(disks), _)
		disk := disks[i]
		// @ assert disk == expected
		if err := verifyDisk(backend, disk); err != nil {
			return fmt.Errorf("recheck storage device %s: %w", disk.Path, err)
		}
		// @ fold CheckedUpTo(disks, i+1)
	}
	return nil
}

// verifyDisk reads the identity through an exclusive open. The kernel refuses
// that open while anything claims the device: a mounted filesystem, swap, an
// imported pool or a device mapping. A claim on a partition also blocks its
// disk, and a claim on a disk its partitions.
//
// @ ensures err == nil ==> diskChecked(disk)
// @ decreases
func verifyDisk(backend storageplanrule.Backend, disk device) (err error) {
	path, err := syspath.NewAbs(disk.Path)
	if err != nil {
		return err
	}
	if err := trustedDevice(path); err != nil {
		return err
	}
	fd, err := unix.Open(disk.Path, unix.O_RDONLY|unix.O_EXCL|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st /*@@@*/ unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return errors.New("not a block device")
	}
	observed, writable, zones, err := observe(disk.Path, st.Rdev)
	if err != nil {
		return err
	}
	if !writable {
		return errors.New("device is read-only")
	}
	if observed != disk {
		return errors.New("device identity changed after confirmation")
	}
	if storageplanrule.AllowDisk(backend, zones) != storageplanrule.PoolAllowed {
		return errors.New("the storage backend cannot use a host-managed SMR disk or one of an unknown kind")
	}
	// @ attest(fd, writable, zones, observed, disk)
	return nil
}

// observe reads the kernel's current identity of one device number.
//
// @ ensures err == nil ==> res.Path == path && res.MajorMinor == numberSpec(number)
// @ decreases
func observe(path string, number uint64) (res device, writable bool, zones storageplanrule.Zones, err error) {
	id := strconv.Itoa(int(unix.Major(number))) + ":" + strconv.Itoa(int(unix.Minor(number)))
	link, err := os.Readlink("/sys/dev/block/" + id)
	if err != nil {
		return device{}, false, storageplanrule.ZonesUnknown, err
	}
	dir, err := syspath.NewAbs("/sys/" + strings.TrimPrefix(link, "../../"))
	if err != nil {
		return device{}, false, storageplanrule.ZonesUnknown, err
	}
	readOnly, err := attribute(dir, syspath.MustName("ro"))
	if err != nil {
		return device{}, false, storageplanrule.ZonesUnknown, err
	}
	size, err := attribute(dir, syspath.MustName("size"))
	if err != nil {
		return device{}, false, storageplanrule.ZonesUnknown, err
	}
	// Only a partition has a start, and its sequence number is the disk's.
	whole := dir
	start, err := attribute(dir, syspath.MustName("start"))
	if err == nil {
		whole = dir.Dir()
	} else if !errors.Is(err, os.ErrNotExist) {
		return device{}, false, storageplanrule.ZonesUnknown, err
	}
	sequence, err := attribute(whole, syspath.MustName("diskseq"))
	if err != nil {
		return device{}, false, storageplanrule.ZonesUnknown, err
	}
	zoned, err := attribute(whole.Join(syspath.MustName("queue")), syspath.MustName("zoned"))
	if err != nil {
		return device{}, false, storageplanrule.ZonesUnknown, err
	}
	return device{Path: path, MajorMinor: id, SysPath: dir.String(), DiskSeq: sequence, Start: start, Size: size}, readOnly == "0", storageplanrule.ParseZones(zoned), nil
}

// attribute is a one-line sysfs value, or empty with an error.
//
// @ requires dir.IsClean() && name.IsValid()
// @ ensures err != nil ==> res == ""
// @ decreases
func attribute(dir syspath.Abs, name syspath.Name) (res string, err error) {
	raw, err := os.ReadFile(dir.Join(name).String())
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(string(raw), "\n"), nil
}

// trustedDevice refuses a path that anyone but root could redirect before the
// storage tools open it again. It accepts a node in /dev or one link to it.
//
// @ requires p.IsClean()
// @ decreases
func trustedDevice(p syspath.Abs) error {
	if err := trustedParents(p); err != nil {
		return err
	}
	kind, err := rootOwned(p)
	if err != nil {
		return err
	}
	if kind == unix.S_IFLNK {
		target, err := os.Readlink(p.String())
		if err != nil {
			return err
		}
		node, err := linkedNode(p.Dir(), target)
		if err != nil {
			return err
		}
		if kind, err = rootOwned(node); err != nil {
			return err
		}
	}
	if kind != unix.S_IFBLK {
		return errors.New("device path does not name a block device")
	}
	return nil
}

// trustedParents requires real directories that only root can change.
//
// @ requires p.IsClean()
// @ decreases
func trustedParents(p syspath.Abs) error {
	dir := p.Dir()
	// @ invariant dir.IsClean()
	// @ decreases 8 - depth
	for depth := 0; depth < 8; depth++ {
		var st /*@@@*/ unix.Stat_t
		if err := unix.Lstat(dir.String(), &st); err != nil {
			return err
		}
		if st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o022 != 0 {
			return errors.New("device path contains an untrusted directory")
		}
		if dir.IsRoot() {
			return nil
		}
		dir = dir.Dir()
	}
	return errors.New("device path is too deep")
}

// @ requires p.IsClean()
// @ decreases
func rootOwned(p syspath.Abs) (kind uint32, err error) {
	var st /*@@@*/ unix.Stat_t
	if err := unix.Lstat(p.String(), &st); err != nil {
		return 0, err
	}
	if st.Uid != 0 {
		return 0, errors.New("device path is not root-owned")
	}
	return st.Mode & unix.S_IFMT, nil
}

// linkedNode resolves a udev link, such as ../../sda in /dev/disk/by-id, to
// its node directly in /dev.
//
// @ requires dir.IsClean()
// @ ensures err == nil ==> res.IsClean() && !res.IsRoot()
// @ decreases
func linkedNode(dir syspath.Abs, target string) (res syspath.Abs, err error) {
	rest := target
	// @ invariant dir.IsClean()
	// @ decreases len(rest)
	for strings.HasPrefix(rest, "../") && len(rest) > 3 {
		rest = rest[3:]
		dir = dir.Dir()
	}
	if dir.String() != "/dev" {
		return syspath.Abs{}, errors.New("device link leaves /dev")
	}
	name, err := syspath.NewName(rest)
	if err != nil {
		return syspath.Abs{}, err
	}
	return dir.Join(name), nil
}

// UnsupportedMedia identifies Linux block majors for floppy and optical drives.
// @ pure
// @ decreases
func UnsupportedMedia(majorMinor string) bool {
	return strings.HasPrefix(majorMinor, "2:") || strings.HasPrefix(majorMinor, "11:")
}

// VirtualDisk reports unsupported media and devices backed by other devices.
// Loop devices back tests.
//
// @ pure
// @ decreases
func VirtualDisk(disk device) bool {
	return UnsupportedMedia(disk.MajorMinor) ||
		strings.HasPrefix(disk.SysPath, "/sys/devices/virtual/block/") &&
			!strings.HasPrefix(disk.SysPath, "/sys/devices/virtual/block/loop")
}
