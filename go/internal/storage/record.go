package storage

import (
	"fmt"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// RecordPath is where nas-setup keeps the Record of the managed pool.
const RecordPath = "/var/lib/nas-storage/layout.json"

// Record says how a pool is built, for an administrator who has to recover it.
// The pool itself always decides: nothing reads a Record to use a pool.
type Record struct {
	Backend storageplanrule.Backend `json:"backend"`
	Pool    string                  `json:"pool"`
	Volume  string                  `json:"volume"`
	// Encryption is the cipher of the volume, or empty for a plain one.
	Encryption string          `json:"encryption"`
	Groups     []RecordedGroup `json:"groups"`
}

// RecordedGroup is one Group of a Record.
type RecordedGroup struct {
	Role   string         `json:"role"`
	Layout string         `json:"layout"`
	Disks  []RecordedDisk `json:"disks"`
}

// RecordedDisk has what finds a disk again. What the host does not say is empty.
type RecordedDisk struct {
	// ID is how the pool calls the disk.
	ID     string `json:"id"`
	Path   string `json:"path"`
	Model  string `json:"model"`
	Serial string `json:"serial"`
	Size   uint64 `json:"size"`

	// gone is a disk that the host does not see. Another one may have its path.
	gone bool
}

// Record describes an imported pool. A disk that is gone keeps what the earlier
// record says about it, because that finds the broken disk in the case. root has
// the zone models, as for Devices.
func (b Backend) Record(pool, volume, root string, earlier Record) (Record, error) {
	record, err := b.structure(pool, volume)
	if err != nil {
		return Record{}, err
	}
	devices, err := b.Devices(root)
	if err != nil {
		return Record{}, err
	}
	known := map[string]RecordedDisk{}
	for _, group := range earlier.Groups {
		for _, disk := range group.Disks {
			known[disk.ID] = disk
		}
	}
	for _, group := range record.Groups {
		for i := range group.Disks {
			disk := &group.Disks[i]
			if found, present := hostDisk(devices, disk.Path); present && !disk.gone {
				disk.Path, disk.Model, disk.Serial = found.StablePath, found.Model, found.Serial
				if found.Size != nil {
					disk.Size = *found.Size
				}
			} else if last, recorded := known[disk.ID]; recorded {
				*disk = last
			}
		}
	}
	return record, nil
}

// structure is a Record with the disks as the pool names them.
func (b Backend) structure(pool, volume string) (Record, error) {
	status, err := b.status(pool)
	if err != nil {
		return Record{}, err
	}
	cipher, err := b.VolumeEncryption(volume)
	if err != nil {
		return Record{}, err
	}
	record := Record{Backend: b.name, Pool: pool, Volume: volume, Encryption: cipher}
	for _, group := range status[pool].groups() {
		disks := []RecordedDisk{}
		for _, member := range group.Members {
			disks = append(disks, RecordedDisk{
				ID: member.ID, Path: member.Path, gone: member.State == "UNAVAIL" || member.State == "REMOVED",
			})
		}
		record.Groups = append(record.Groups, RecordedGroup{group.Role, group.Layout, disks})
	}
	if len(record.Groups) == 0 {
		return Record{}, fmt.Errorf("%w: pool %s has no disks", ErrAnswer, pool)
	}
	return record, nil
}

// hostDisk finds the whole disk with the device at path, which may be a partition.
func hostDisk(devices []Device, path string) (Device, bool) {
	number, _ := DeviceNumber(path) // empty for a path that is no device
	at := slices.IndexFunc(devices, func(device Device) bool {
		return device.Identity == number || device.Path == path || device.StablePath == path
	})
	if at < 0 {
		return Device{}, false
	}
	if found := devices[at]; found.Type != "part" {
		return found, true
	}
	at = slices.IndexFunc(devices, func(device Device) bool { return device.Identity == devices[at].Parent })
	if at < 0 {
		return Device{}, false
	}
	return devices[at], true
}

// Differences says in what the pool differs from its record. The names of the
// devices do not count, because they can change with every start.
func (b Backend) Differences(pool, volume string, recorded Record) ([]string, error) {
	current, err := b.structure(pool, volume)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, field := range []struct{ name, current, recorded string }{
		{"file system", string(current.Backend), string(recorded.Backend)},
		{"pool", current.Pool, recorded.Pool},
		{"dataset", current.Volume, recorded.Volume},
		{"encryption", current.Encryption, recorded.Encryption},
		{"disks", current.arrangement(), recorded.arrangement()},
	} {
		if field.current != field.recorded {
			found = append(found, field.name)
		}
	}
	return found, nil
}

// arrangement is the same for two records with the same disks in the same groups.
func (r Record) arrangement() string {
	groups := []string{}
	for _, group := range r.Groups {
		disks := []string{}
		for _, disk := range group.Disks {
			disks = append(disks, disk.ID)
		}
		slices.Sort(disks)
		groups = append(groups, group.Role+" "+group.Layout+" "+strings.Join(disks, " "))
	}
	slices.Sort(groups)
	return strings.Join(groups, "\n")
}
