// Package storage asks the backend of the managed pool what setup, health, the
// update and the backup need to know. It is the only place where they meet the
// commands of ZFS. What a backend can do, and which disks it accepts, is decided
// in storageplanrule. The commands nas-setup-storage and nas-zfs change storage.
package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// Result is what a command answered.
type Result struct {
	Code           int
	Stdout, Stderr string
}

// Run runs one command. The error is for a command that gave no answer.
type Run func(argv ...string) (Result, error)

// Backend answers questions about pools and the volumes in them.
type Backend struct{ run Run }

// Open returns the backend with this name. An unknown one answers no question.
func Open(name storageplanrule.Backend, run Run) Backend {
	if name != storageplanrule.ZFS {
		return Backend{func(...string) (Result, error) {
			return Result{}, fmt.Errorf("unknown storage backend %q", name)
		}}
	}
	return Backend{run}
}

// answer is the output of a command that must succeed.
func (b Backend) answer(argv ...string) (string, error) {
	result, err := b.run(argv...)
	if err != nil {
		return "", err
	}
	if result.Code != 0 {
		return "", fmt.Errorf("%s: exit status %d: %s", argv[0], result.Code, strings.TrimSpace(result.Stderr))
	}
	return strings.TrimSpace(result.Stdout), nil
}

func (b Backend) exists(program, name string) (bool, error) {
	result, err := b.run(program, "list", "-H", name)
	if err != nil {
		return false, err
	}
	if result.Code == 0 {
		return true, nil
	}
	reason := strings.TrimSpace(result.Stderr)
	if result.Code == 1 && reason == "" || strings.Contains(reason, "no such pool") || strings.Contains(reason, "does not exist") {
		return false, nil
	}
	return false, fmt.Errorf("Unable to tell whether %s exists: %s", name, reason)
}

// PoolPresent reports whether the pool is imported.
func (b Backend) PoolPresent(pool string) (bool, error) { return b.exists("zpool", pool) }

// VolumePresent reports whether the volume exists in an imported pool.
func (b Backend) VolumePresent(volume string) (bool, error) { return b.exists("zfs", volume) }

// PoolImportable reports whether disks hold the pool although it is not
// imported, as after a new installation of the system disk.
func (b Backend) PoolImportable(pool string) (bool, error) {
	// zpool import without a name only lists, and exits 1 when nothing is
	// available.
	listed, err := b.run("zpool", "import")
	if err != nil {
		return false, err
	}
	if listed.Code > 1 {
		return false, fmt.Errorf("Unable to list importable ZFS pools: %s", strings.TrimSpace(listed.Stderr))
	}
	return slices.ContainsFunc(strings.Split(listed.Stdout, "\n"), func(line string) bool {
		fields := strings.Fields(line)
		return len(fields) >= 2 && fields[0] == "pool:" && fields[1] == pool
	}), nil
}

// ImportPool imports the pool and mounts nothing.
func (b Backend) ImportPool(pool string) error {
	_, err := b.answer("zpool", "import", "-N", pool)
	return err
}

// VolumeEncryption is the cipher of the volume, or empty for a plain one.
func (b Backend) VolumeEncryption(volume string) (string, error) {
	cipher, err := b.answer("zfs", "get", "-H", "-o", "value", "encryption", volume)
	if cipher == "off" {
		cipher = ""
	}
	return cipher, err
}

// VolumeState is whether the data of a volume can be reached.
type VolumeState struct{ Mounted, Locked bool }

// VolumeState reads the state of the volume.
func (b Backend) VolumeState(volume string) (VolumeState, error) {
	out, err := b.answer("zfs", "get", "-H", "-o", "value", "mounted,keystatus", volume)
	if err != nil {
		return VolumeState{}, err
	}
	values := strings.Fields(out)
	if len(values) != 2 {
		return VolumeState{}, fmt.Errorf("%w: %q", ErrAnswer, out)
	}
	return VolumeState{Mounted: values[0] == "yes", Locked: values[1] == "unavailable"}, nil
}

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

// Pools lists the imported pools.
func (b Backend) Pools() ([]Pool, error) {
	out, err := b.answer("zpool", "list", "-H", "-o", "name,health,capacity")
	if err != nil {
		return nil, err
	}
	pools := []Pool{}
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, fmt.Errorf("%w: %q", ErrAnswer, line)
		}
		pool := Pool{Name: fields[0], State: fields[1], UsedPercent: -1}
		switch fields[1] {
		case "ONLINE":
			pool.Condition = Online
		case "DEGRADED":
			pool.Condition = Degraded
		}
		if used, err := strconv.Atoi(strings.TrimSuffix(fields[2], "%")); err == nil {
			pool.UsedPercent = used
		}
		pools = append(pools, pool)
	}
	return pools, nil
}

// ListVolumes reports whether the volumes of the imported pools can be read.
func (b Backend) ListVolumes() error {
	_, err := b.answer("zfs", "list")
	return err
}

// Layout is how a pool is built. Devices are the paths of its disks or
// partitions.
type Layout struct {
	Redundancy storageplanrule.Redundancy
	Devices    []string
}

type vdev struct {
	Type  string          `json:"vdev_type"`
	Path  string          `json:"path"`
	Vdevs map[string]vdev `json:"vdevs"`
}

// Layout reads the disks of an imported pool. The data needs every group of
// disks, so the weakest group decides about the redundancy.
func (b Backend) Layout(pool string) (Layout, error) {
	out, err := b.answer("zpool", "status", "-j", pool)
	if err != nil {
		return Layout{}, err
	}
	var document struct {
		Pools map[string]struct {
			Vdevs   map[string]vdev `json:"vdevs"`
			Special map[string]vdev `json:"special"`
			Dedup   map[string]vdev `json:"dedup"`
		} `json:"pools"`
	}
	if err := json.Unmarshal([]byte(out), &document); err != nil {
		return Layout{}, fmt.Errorf("%w: %w", ErrAnswer, err)
	}
	found := document.Pools[pool]
	var groups []vdev
	for _, root := range found.Vdevs {
		groups = slices.AppendSeq(groups, maps.Values(root.Vdevs))
	}
	groups = slices.AppendSeq(groups, maps.Values(found.Special))
	groups = slices.AppendSeq(groups, maps.Values(found.Dedup))
	layout := Layout{}
	for _, group := range groups {
		redundancy := storageplanrule.NoRedundancy
		switch group.Type {
		case "mirror":
			redundancy = storageplanrule.Mirror
		case "raidz", "draid":
			redundancy = storageplanrule.Parity
		case "hole":
			continue // what remains of a removed disk
		}
		if layout.Redundancy == "" || redundancy == storageplanrule.NoRedundancy {
			layout.Redundancy = redundancy
		}
		layout.Devices = group.devices(layout.Devices)
	}
	if len(layout.Devices) == 0 {
		return Layout{}, fmt.Errorf("%w: pool %s has no disks", ErrAnswer, pool)
	}
	slices.Sort(layout.Devices)
	return layout, nil
}

func (v vdev) devices(found []string) []string {
	if v.Type == "disk" {
		return append(found, v.Path)
	}
	for _, child := range v.Vdevs {
		found = child.devices(found)
	}
	return found
}
