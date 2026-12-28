// Package storage asks the backend of the managed pool what setup, health, the
// update and the backup need to know. It is the only place where they meet the
// commands of ZFS. What a backend can do, and which disks it accepts, is decided
// in storageplanrule. The commands nas-setup-storage and nas-storage change storage.
package storage

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// Result is what a command answered.
type Result struct {
	Code           int
	Stdout, Stderr string
}

// Run runs one command. The error is for a command that gave no answer. It is an
// alias because Gobra cannot encode a field of a defined function type.
type Run = func(argv ...string) (Result, error)

// Backend asks about pools and the volumes in them, and changes them. Every
// backend describes a disk, a group and a pool with the states ONLINE, DEGRADED
// and UNAVAIL; it may add others for a disk or a pool that does not work.
type Backend interface {
	// PoolPresent reports whether the pool is imported.
	PoolPresent(pool string) (bool, error)
	// Pools lists the imported pools.
	Pools() ([]Pool, error)
	// PoolDisks lists the imported pools with their disks.
	PoolDisks() ([]PoolDisks, error)
	// Layout reads the disks of an imported pool. The data needs every group of
	// disks, so the weakest group decides about the redundancy.
	Layout(pool string) (Layout, error)
	// Work names what the imported pools do for hours, or is empty.
	Work() (string, error)

	// Importable lists the pools that are on the disks but not imported, as
	// after a new installation of the system disk.
	Importable() ([]Importable, error)
	// InspectPool reads what a pool holds that is not imported. It writes
	// nothing to the disks.
	InspectPool(pool string) (Inspection, error)
	// AdoptPool imports a pool that somebody else made and mounts nothing. The
	// other system can still read it. usedElsewhere overrides that another
	// system never exported the pool.
	AdoptPool(pool string, usedElsewhere bool) error

	// Replace moves the data of a member to the new disk. The old disk stays in
	// the pool until that is finished, if it still works.
	Replace(pool, member string, disk setuprule.ApprovedDevices) error
	// Widen adds a disk to a group.
	Widen(pool string, group Group, disk setuprule.ApprovedDevices) error
	// AddGroup adds a new group of disks to the pool.
	AddGroup(pool, layout string, disks setuprule.ApprovedDevices) error
	// Grow uses the whole size of the disks of a group.
	Grow(pool string, group Group) error

	// VolumePresent reports whether the volume exists in an imported pool.
	VolumePresent(volume string) (bool, error)
	// VolumeEncryption is the cipher of the volume, or empty for a plain one.
	VolumeEncryption(volume string) (string, error)
	// VolumeState reads the state of the volume.
	VolumeState(volume string) (VolumeState, error)
	// VolumeSettings returns what the administrator set on the volume itself,
	// in the form that CreateVolume and Clone take.
	VolumeSettings(volume string) ([]string, error)
	// ListVolumes reports whether the volumes of the imported pools can be read.
	ListVolumes() error
	// Children lists the volumes below the volume.
	Children(volume string) ([]string, error)
	// Space reads the space of the volume in bytes.
	Space(volume string) (Space, error)
	// Mountpoint is where the backend mounts the volume.
	Mountpoint(volume string) (string, error)
	// CreateVolume makes a volume that is mounted at the path.
	CreateVolume(volume, mountpoint string, settings []string) error
	// DestroyVolume removes a volume with its snapshots. One with a clone is
	// refused.
	DestroyVolume(volume string) error

	// CreateSnapshot makes a read-only copy of the volume as it is now.
	CreateSnapshot(volume, name string) error
	// Snapshots lists the snapshots of exactly this volume as volume@name.
	Snapshots(volume string) ([]string, error)
	// NewestSnapshots lists the snapshots of exactly this volume, the newest
	// first.
	NewestSnapshots(volume string) ([]Snapshot, error)
	// SnapshotPath is where the files of a snapshot of the volume mounted at
	// mountpoint appear.
	SnapshotPath(mountpoint, name string) string
	// DestroySnapshot removes one snapshot. A snapshot that is already gone is a
	// success; one with a hold or a clone is refused.
	DestroySnapshot(volume, name string) error
	// Clone makes a volume that starts with the content of a snapshot. Both
	// share their blocks until one of them changes.
	Clone(volume, name, clone, mountpoint string, settings []string) error
	// ClonedFrom reports whether the volume needs a snapshot of the other one.
	ClonedFrom(clone, volume string) (bool, error)
	// Promote moves the shared snapshots to the clone, which then needs its
	// origin no more.
	Promote(clone string) error

	// Devices lists the block devices of the host with the zone models below
	// root, and why this backend refuses one.
	Devices(root string) ([]Device, error)
	// Erase removes the marks of filesystems, pools and partitions from the
	// disks.
	Erase(disks setuprule.ApprovedDevices) error

	// structure is a Record with the disks as the pool names them.
	structure(pool, volume string) (Record, error)
}

// Selected is the backend that the operator chose in setup. Every unit and
// command of the NAS gets the choice in its environment.
func Selected() storageplanrule.Backend {
	return cmp.Or(storageplanrule.Backend(os.Getenv("NAS_STORAGE_BACKEND")), storageplanrule.ZFS)
}

// Open returns the backend with this name. An unknown one answers no question.
func Open(name storageplanrule.Backend, run Run) Backend {
	if name != storageplanrule.ZFS {
		run = func(...string) (Result, error) {
			return Result{}, fmt.Errorf("unknown storage backend %q", name)
		}
	}
	return zfs{tools{name, run}}
}

// tools runs the commands of a backend, and those that all of them share.
type tools struct {
	name storageplanrule.Backend
	run  Run
}

// answer is the output of a command that must succeed.
func (t tools) answer(argv ...string) (string, error) {
	result, err := t.run(argv...)
	if err != nil {
		return "", err
	}
	if result.Code != 0 {
		return "", fmt.Errorf("%s: exit status %d: %s", argv[0], result.Code, strings.TrimSpace(result.Stderr))
	}
	return strings.TrimSpace(result.Stdout), nil
}

// VolumeState is whether the data of a volume can be reached.
type VolumeState struct{ Mounted, Locked bool }

// ErrAnswer is an answer that this version does not understand.
var ErrAnswer = errors.New("unexpected answer about the storage")

// Condition is how well a pool serves its data.
type Condition int

// A degraded pool serves all data without its full redundancy. In any other
// state than these two it can lose what is written.
const (
	Unusable Condition = iota
	Degraded
	Online
)

// Pool is one imported pool.
type Pool struct {
	Name string
	Condition
	// State is the word of the backend.
	State string
	// UsedPercent is -1 when the pool does not say.
	UsedPercent int
}

// Layout is how a pool is built. Devices are the paths of its disks or
// partitions.
type Layout struct {
	Redundancy storageplanrule.Redundancy
	Devices    []string
}

// Space is what a volume and those below it use, and what they can still use.
type Space struct{ Used, Free uint64 }

// Snapshot is a read-only copy of a volume.
type Snapshot struct {
	Name    string
	Created time.Time
}
