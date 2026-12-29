package nasdoctor

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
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
			remediation("Replace the disk with one that the storage backend supports")}
	case layout.Redundancy == storageplanrule.NoRedundancy:
		return record, []Check{check(id, Info, "The pool has no redundancy: one failed disk loses the data that is not backed up")}
	}
	return record, []Check{check(id, OK, "The data survives the loss of a disk ("+string(layout.Redundancy)+")")}
}

// recordChecks compares the pool with the record for a recovery. The pool is
// right when they differ.
func (d *Doctor) recordChecks() []Check {
	const id, renew = "storage.record", "Run systemctl start nas-storage-record.service"
	if d.cfg.Pool == "" || d.setupAge() == 0 {
		return nil
	}
	raw, err := os.ReadFile(d.cfg.StorageRecord)
	if errors.Is(err, fs.ErrNotExist) {
		return []Check{check(id, Warning, "Nothing records how the pool is built, which a recovery may need").remediation(renew)}
	}
	var recorded storage.Record
	if err == nil {
		err = json.Unmarshal(raw, &recorded)
	}
	if err != nil {
		return []Check{check(id, Warning, "The record of the pool cannot be read").detail(err.Error()).remediation(renew)}
	}
	present, err := d.storage().PoolPresent(d.cfg.Pool)
	if err != nil {
		return nil // poolCheck reports it
	}
	if !present {
		if recorded.Pool == d.cfg.Pool {
			return nil // poolCheck reports it
		}
		return []Check{check(id, Critical, "The NAS looks for another pool than the one it had").
			detail("It looks for " + d.cfg.Pool + ", the record names " + recorded.Pool).
			remediation("Restore /var/lib/nas-storage/choice.env from a backup")}
	}
	differences, err := storage.Differences(d.storage(), d.cfg.Pool, d.cfg.Dataset, recorded)
	var checks []Check
	switch {
	case err != nil:
		checks = append(checks, check(id, Indeterminate, "The pool cannot be compared with its record").detail(err.Error()))
	case len(differences) != 0:
		checks = append(checks, check(id, Warning, "The record of the pool is out of date").detail("It differs in: "+strings.Join(differences, ", ")).remediation(renew))
	default:
		checks = append(checks, check(id, OK, "The record of the pool is up to date"))
	}
	if d.cfg.StorageBackend == storageplanrule.Btrfs && recorded.Encryption != "" {
		checks = append(checks, d.luksHeaderCheck(recorded))
	}
	return checks
}

func (d *Doctor) luksHeaderCheck(recorded storage.Record) Check {
	const id = "storage.luks-headers"
	const fix = "Run nas-storage backup-luks-headers"
	var uuids []string
	for _, g := range recorded.Groups {
		for _, disk := range g.Disks {
			if disk.LUKSUUID != "" {
				uuids = append(uuids, disk.LUKSUUID)
			}
		}
	}
	if len(uuids) == 0 {
		return check(id, Warning, "Encrypted Btrfs record lists no LUKS2 UUIDs").remediation("Run systemctl start nas-storage-record.service")
	}
	missing, invalid := storage.VerifyLUKSHeaderBackups(d.cfg.HeaderBackupDir, d.cfg.Pool, uuids)
	if len(missing) == 0 && len(invalid) == 0 {
		return check(id, OK, "LUKS2 header backups are present and valid")
	}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, "missing: "+strings.Join(missing, ", "))
	}
	if len(invalid) > 0 {
		parts = append(parts, "invalid: "+strings.Join(invalid, ", "))
	}
	return check(id, Warning, "LUKS2 header backups need attention").detail(strings.Join(parts, "; ")).remediation(fix)
}

func deviceZones(path string) (storageplanrule.Zones, error) {
	number, err := storage.DeviceNumber(path)
	if err != nil {
		return storageplanrule.ZonesUnknown, err
	}
	return storage.ReadZones(storage.SysBlockRoot, number)
}
