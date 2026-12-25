package nasdoctor

import (
	"errors"
	"io/fs"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// PoolRecord is the managed pool: what its backend can do and how it is built.
// Nothing stores it. Fields that nobody could read are missing.
type PoolRecord struct {
	Name         string                       `json:"name"`
	Backend      storageplanrule.Backend      `json:"backend"`
	Capabilities storageplanrule.Capabilities `json:"capabilities"`
	// Encryption is the cipher of the NAS dataset, or "none".
	Encryption string                     `json:"encryption,omitempty"`
	Redundancy storageplanrule.Redundancy `json:"redundancy,omitempty"`
	Disks      []PoolDisk                 `json:"disks,omitempty"`
}

// PoolDisk is one disk or partition of the pool.
type PoolDisk struct {
	Path  string                `json:"path"`
	Zones storageplanrule.Zones `json:"zones"`
}

func (d *Doctor) storage() storage.Backend {
	return storage.Open(d.cfg.StorageBackend, func(argv ...string) (storage.Result, error) {
		result, err := d.run(argv, 30*time.Second)
		return storage.Result{Code: result.ReturnCode, Stdout: result.Stdout, Stderr: result.Stderr}, err
	})
}

// poolRecord is nil until setup has finished and while the pool is not
// imported, which poolCheck reports.
func (d *Doctor) poolRecord() (*PoolRecord, []Check) {
	const id = "storage.layout"
	if d.cfg.Pool == "" || d.setupAge() == 0 {
		return nil, nil
	}
	if present, err := d.storage().PoolPresent(d.cfg.Pool); err != nil || !present {
		return nil, nil
	}
	can, _ := storageplanrule.CapabilitiesOf(d.cfg.StorageBackend)
	record := &PoolRecord{Name: d.cfg.Pool, Backend: d.cfg.StorageBackend, Capabilities: can}
	if cipher, err := d.storage().VolumeEncryption(d.cfg.Dataset); err == nil {
		record.Encryption = cipher
		if cipher == "" {
			record.Encryption = "none"
		}
	}
	layout, err := d.storage().Layout(d.cfg.Pool)
	if err != nil {
		return record, []Check{check(id, Indeterminate, "The disks of the pool cannot be listed").detail(err.Error())}
	}
	record.Redundancy = layout.Redundancy
	status, problems := OK, []string{}
	for _, path := range layout.Devices {
		zones, err := d.zones(path)
		record.Disks = append(record.Disks, PoolDisk{path, zones})
		if errors.Is(err, fs.ErrNotExist) {
			continue // a failed or removed disk, which poolCheck reports
		}
		verdict := storageplanrule.AllowDisk(d.cfg.StorageBackend, zones)
		if verdict == storageplanrule.PoolAllowed {
			continue
		}
		level := Critical
		if verdict == storageplanrule.DiskZonesUnknown {
			level = Warning
		}
		status = worse(status, level)
		problems = append(problems, path+": "+storage.Explain(verdict))
	}
	switch {
	case status != OK:
		return record, []Check{check(id, status, "The pool contains an unsuitable disk").detail(strings.Join(problems, "; ")).
			remediation("Replace the disk with one that ZFS supports")}
	case layout.Redundancy == storageplanrule.NoRedundancy:
		return record, []Check{check(id, Info, "The pool has no redundancy: one failed disk loses the data that is not backed up")}
	}
	return record, []Check{check(id, OK, "The data survives the loss of a disk ("+string(layout.Redundancy)+")")}
}

func deviceZones(path string) (storageplanrule.Zones, error) {
	number, err := storage.DeviceNumber(path)
	if err != nil {
		return storageplanrule.ZonesUnknown, err
	}
	return storage.ReadZones(storage.SysBlockRoot, number)
}
