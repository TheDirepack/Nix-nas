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
	Topology string   `json:"topology"`
	Devices  []string `json:"devices"`
	// Size is about how many bytes of data fit into it.
	Size uint64 `json:"size"`
	// Spare is how many disks may fail without a loss.
	Spare int `json:"spare"`
}

// presetLayouts are the layouts to propose for this many disks, the recommended
// one first: one failed disk loses nothing, and from five disks on not two.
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

// storagePresets proposes pools of the empty disks. A disk that holds something
// is only used when the operator selects it.
func storagePresets(backend storageplanrule.Backend, devices []storage.Device) []storagePreset {
	presets := []storagePreset{}
	disks := presetDisks(devices)
	if len(disks) == 0 {
		return presets
	}
	paths := make([]string, len(disks))
	shapes := make([]storageplanrule.Disk, len(disks))
	for i, disk := range disks {
		paths[i] = disk.StablePath
		// #nosec G115 -- a size divided by 512 fits.
		shapes[i] = storageplanrule.Disk{Zones: storageplanrule.Conventional, Sectors: int(*disk.Size / sectorSize)}
	}
	for _, topology := range presetLayouts(len(disks)) {
		if verdict, _ := storageplanrule.AllowPool(backend, topology, shapes); verdict != storageplanrule.PoolAllowed {
			continue
		}
		spare := storageplanrule.SpareDisks(topology, len(disks))
		presets = append(presets, storagePreset{
			Topology: topology, Devices: paths, Spare: spare,
			// #nosec G115 -- SpareDisks is less than the number of disks.
			Size: *disks[0].Size * uint64(len(disks)-spare),
		})
	}
	return presets
}

// presetDisks selects the empty disks of about the same size that hold the most
// together, the smallest one first.
func presetDisks(devices []storage.Device) []storage.Device {
	var empty []storage.Device
	for _, device := range devices {
		// Without a refusal the backend can write to it.
		if device.Type == "disk" && device.Available && device.Refusal == "" && len(device.Contents) == 0 &&
			device.Size != nil && *device.Size/sectorSize > 0 && *device.Size <= math.MaxInt64 {
			empty = append(empty, device)
		}
	}
	slices.SortStableFunc(empty, func(a, b storage.Device) int { return cmp.Compare(*a.Size, *b.Size) })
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
