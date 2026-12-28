package nassetup

import (
	"cmp"
	"math"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

const sectorSize = 512

// storagePreset is a pool that works on the empty disks of this machine. The
// operator can use it as it is or change it.
type storagePreset struct {
	Backend  storageplanrule.Backend `json:"backend"`
	Topology string                  `json:"topology"`
	Devices  []string                `json:"devices"`
	// Size is about how many bytes of data fit into it.
	Size uint64 `json:"size"`
	// Spare is how many disks may fail without a loss.
	Spare int `json:"spare"`
	// Mixed is true when the preset combines disks of different sizes.
	Mixed bool `json:"mixed,omitempty"`
}

// presetLayouts are the ZFS layouts to propose for this many disks, the
// recommended one first: one failed disk loses nothing, and from five disks on
// not two.
func presetLayouts(count int) []string {
	switch {
	case count < 2:
		return []string{"single"}
	case count == 2:
		return []string{"mirror", "stripe"}
	case count == 3:
		return []string{"raidz1", "stripe"}
	case count == 4:
		return []string{"raidz1", "raidz2", "stripe"}
	}
	return []string{"raidz2", "raidz1", "raidz3", "stripe"}
}

// btrfsPresetLayouts are the Btrfs layouts to propose for this many disks.
// raid0 and raid10 are offered only under Advanced.
func btrfsPresetLayouts(count int) []string {
	switch {
	case count < 2:
		return []string{"single"}
	case count == 2:
		return []string{"raid1"}
	case count == 3:
		return []string{"raid1", "raid1c3"}
	case count == 4:
		return []string{"raid1", "raid1c3", "raid1c4"}
	}
	return []string{"raid1c3", "raid1", "raid1c4"}
}

// storagePresets proposes pools of the empty disks for one backend. A disk that
// holds something is only used when the operator selects it.
func storagePresets(backend storageplanrule.Backend, devices []storage.Device) []storagePreset {
	switch backend {
	case storageplanrule.ZFS:
		return zfsPresets(devices)
	case storageplanrule.Btrfs:
		return btrfsPresets(devices)
	}
	return []storagePreset{}
}

// allStoragePresets proposes pools across ZFS and Btrfs, ordered with the
// recommended option first. When empty disks differ in size and Btrfs can give
// redundancy across more of them than ZFS, the mixed-size Btrfs preset comes
// first.
func allStoragePresets(preferred storageplanrule.Backend, devices []storage.Device) []storagePreset {
	zfs := zfsPresets(devices)
	btrfs := btrfsPresets(devices)
	if preferred == storageplanrule.Btrfs {
		return append(btrfs, zfs...)
	}
	if len(btrfs) > 0 && btrfs[0].Mixed && btrfs[0].Spare > 0 &&
		(len(zfs) == 0 || zfs[0].Spare == 0 || len(btrfs[0].Devices) > len(zfs[0].Devices)) {
		out := make([]storagePreset, 0, len(zfs)+len(btrfs))
		out = append(out, btrfs[0])
		out = append(out, zfs...)
		return append(out, btrfs[1:]...)
	}
	return append(zfs, btrfs...)
}

func zfsPresets(devices []storage.Device) []storagePreset {
	presets := []storagePreset{}
	disks := presetDisks(devices)
	if len(disks) == 0 {
		return presets
	}
	paths, shapes, _ := presetShapes(disks)
	for _, topology := range presetLayouts(len(disks)) {
		if verdict, _ := storageplanrule.AllowPool(storageplanrule.ZFS, topology, shapes); verdict != storageplanrule.PoolAllowed {
			continue
		}
		spare := storageplanrule.SpareDisks(topology, len(disks))
		presets = append(presets, storagePreset{
			Backend: storageplanrule.ZFS, Topology: topology, Devices: paths, Spare: spare,
			// #nosec G115 -- SpareDisks is less than the number of disks.
			Size: *disks[0].Size * uint64(len(disks)-spare),
		})
	}
	return presets
}

func btrfsPresets(devices []storage.Device) []storagePreset {
	presets := []storagePreset{}
	disks := emptyConventionalDisks(devices)
	if len(disks) == 0 {
		return presets
	}
	paths, shapes, sectors := presetShapes(disks)
	mixed := sectors[len(sectors)-1]-sectors[0] > storageplanrule.SizeTolerance
	for _, topology := range btrfsPresetLayouts(len(disks)) {
		if verdict, _ := storageplanrule.AllowPool(storageplanrule.Btrfs, topology, shapes); verdict != storageplanrule.PoolAllowed {
			continue
		}
		usable := storageplanrule.BtrfsUsable(topology, sectors)
		if usable <= 0 {
			continue
		}
		presets = append(presets, storagePreset{
			Backend: storageplanrule.Btrfs, Topology: topology, Devices: paths,
			Spare: storageplanrule.SpareDisks(topology, len(disks)),
			// #nosec G115 -- usable is non-negative sectors from disk sizes <= MaxInt64.
			Size:  uint64(usable) * sectorSize,
			Mixed: mixed,
		})
	}
	return presets
}

func presetShapes(disks []storage.Device) ([]string, []storageplanrule.Disk, []int) {
	paths := make([]string, len(disks))
	shapes := make([]storageplanrule.Disk, len(disks))
	sectors := make([]int, len(disks))
	for i, disk := range disks {
		paths[i] = disk.StablePath
		// #nosec G115 -- a size divided by 512 fits.
		sec := int(*disk.Size / sectorSize)
		sectors[i] = sec
		shapes[i] = storageplanrule.Disk{Zones: storageplanrule.Conventional, Sectors: sec}
	}
	return paths, shapes, sectors
}

func emptyConventionalDisks(devices []storage.Device) []storage.Device {
	var empty []storage.Device
	for _, device := range devices {
		// Without a refusal the backend can write to it.
		if device.Type == "disk" && device.Available && device.Refusal == "" && len(device.Contents) == 0 &&
			device.Size != nil && *device.Size/sectorSize > 0 && *device.Size <= math.MaxInt64 {
			empty = append(empty, device)
		}
	}
	slices.SortStableFunc(empty, func(a, b storage.Device) int { return cmp.Compare(*a.Size, *b.Size) })
	return empty
}

// presetDisks selects the empty disks of about the same size that hold the most
// together, the smallest one first.
func presetDisks(devices []storage.Device) []storage.Device {
	empty := emptyConventionalDisks(devices)
	var best []storage.Device
	var most uint64
	for from := range empty {
		to := from
		for to < len(empty) && *empty[to].Size/sectorSize-*empty[from].Size/sectorSize <= storageplanrule.SizeTolerance {
			to++
		}
		// #nosec G115 -- to is greater than from.
		if total := *empty[from].Size * uint64(to-from); total > most {
			best, most = empty[from:to], total
		}
	}
	return best
}
