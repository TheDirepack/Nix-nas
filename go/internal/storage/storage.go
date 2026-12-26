// Package storage asks the backend of the managed pool what setup, health, the
// update and the backup need to know. It is the only place where they meet the
// commands of ZFS. What a backend can do, and which disks it accepts, is decided
// in storageplanrule. The commands nas-setup-storage and nas-zfs change storage.
package storage

import (
	"errors"
	"fmt"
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

// Run runs one command. The error is for a command that gave no answer. It is an
// alias because Gobra cannot encode a field of a defined function type.
type Run = func(argv ...string) (Result, error)

// Backend answers questions about pools and the volumes in them.
type Backend struct {
	name storageplanrule.Backend
	run  Run
}

// Open returns the backend with this name. An unknown one answers no question.
func Open(name storageplanrule.Backend, run Run) Backend {
	if name != storageplanrule.ZFS {
		return Backend{name, func(...string) (Result, error) {
			return Result{}, fmt.Errorf("unknown storage backend %q", name)
		}}
	}
	return Backend{name, run}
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

func (b Backend) listed(program, name string) (bool, error) {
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
func (b Backend) PoolPresent(pool string) (bool, error) { return b.listed("zpool", pool) }

// VolumePresent reports whether the volume exists in an imported pool.
func (b Backend) VolumePresent(volume string) (bool, error) { return b.listed("zfs", volume) }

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

// Layout reads the disks of an imported pool. The data needs every group of
// disks, so the weakest group decides about the redundancy.
func (b Backend) Layout(pool string) (Layout, error) {
	status, err := b.status(pool)
	if err != nil {
		return Layout{}, err
	}
	layout := Layout{}
	for _, group := range status[pool].groups() {
		if group.Role == "logs" {
			continue
		}
		if layout.Redundancy == "" || group.redundancy == storageplanrule.NoRedundancy {
			layout.Redundancy = group.redundancy
		}
		for _, member := range group.Members {
			layout.Devices = append(layout.Devices, member.Path)
		}
	}
	if len(layout.Devices) == 0 {
		return Layout{}, fmt.Errorf("%w: pool %s has no disks", ErrAnswer, pool)
	}
	slices.Sort(layout.Devices)
	return layout, nil
}
