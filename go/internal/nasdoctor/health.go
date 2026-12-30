package nasdoctor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/cloudsync"
	"github.com/TheDirepack/Nix-nas/go/internal/osupdate"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

const (
	systemDiskPercent = 10
	// The longest schedule that the backup status accepts is a weekly one.
	firstBackupDeadline = 8 * 24 * time.Hour
)

// setupAge is the time since the first-start setup finished; zero before that.
func (d *Doctor) setupAge() time.Duration {
	info, err := os.Stat(d.cfg.SetupState)
	if err != nil {
		return 0
	}
	return max(1, d.now().Sub(info.ModTime()))
}

func (d *Doctor) storageChecks() []Check {
	checks := []Check{d.poolCheck(), d.spaceCheck("/")}
	if _, err := os.Stat("/boot"); err == nil {
		checks = append(checks, d.spaceCheck("/boot"))
	}
	if d.cfg.Dataset != "" && d.setupAge() > 0 {
		checks = append(checks, d.datasetCheck(), d.encryptionCheck())
	}
	return checks
}

// output runs a fixed command and returns its trimmed standard output.
func (d *Doctor) output(argv ...string) (string, error) {
	result, err := d.run(argv, 30*time.Second)
	if err != nil {
		return "", err
	}
	if result.ReturnCode != 0 {
		return "", fmt.Errorf("%s: exit status %d: %s", argv[0], result.ReturnCode, strings.TrimSpace(result.Stderr))
	}
	return strings.TrimSpace(result.Stdout), nil
}

// poolText is how the operator of a storage backend calls its pools. repair is
// for a pool that is there, find for the managed pool that is not.
type poolText struct{ kind, usable, repair, find string }

func (d *Doctor) poolText() poolText {
	if d.cfg.StorageBackend == storageplanrule.Btrfs {
		return poolText{"Btrfs", "present",
			"Run btrfs filesystem show to find missing disks and, while the pool is mounted, btrfs device stats to find failing ones; replace them or free space",
			"Run lsblk --fs and look for the label of the pool: reconnect its disks if they are missing, or run nas-secrets activate if they are locked (crypto_LUKS)"}
	}
	return poolText{"ZFS", "imported", "Run zpool status -x and replace failing disks or free space",
		"Run zpool import to see whether the pool is on the disks, reconnect missing disks, then run nas-secrets activate"}
}

func (d *Doctor) poolCheck() Check {
	const id = "storage.pools"
	text := d.poolText()
	pools, err := d.storage().Pools()
	if err != nil {
		return check(id, Indeterminate, text.kind+" pools cannot be inspected").detail(err.Error())
	}
	status, problems, remedies, found := OK, []string{}, []string{}, false
	for _, pool := range pools {
		found = found || pool.Name == d.cfg.Pool
		if pool.Condition != storage.Online {
			level := Critical
			if pool.Condition == storage.Degraded {
				level = Warning
			}
			status = worse(status, level)
			problems = append(problems, pool.Name+" is "+pool.State)
		}
		if level := storageplanrule.CapacityLevel(pool.UsedPercent); level != storageplanrule.CapacityFine {
			full := Warning
			if level == storageplanrule.CapacityCritical {
				full = Critical
			}
			status = worse(status, full)
			problems = append(problems, fmt.Sprintf("%s is %d%% full", pool.Name, pool.UsedPercent))
		}
	}
	if len(problems) != 0 {
		remedies = append(remedies, text.repair)
	}
	if d.cfg.Pool != "" && !found && d.setupAge() > 0 && d.lifecycle() != locked {
		status, remedies = Critical, append(remedies, text.find)
		problems = append(problems, d.cfg.Pool+" is not "+text.usable)
	}
	if status != OK {
		return check(id, status, "A "+text.kind+" pool needs attention").detail(strings.Join(problems, "; ")).
			remediation(strings.Join(remedies, ". "))
	}
	if d.cfg.Pool != "" && !found && d.lifecycle() == locked {
		return check(id, Info, "The managed pool is checked after unlocking the NAS").observed(MissingObservation)
	}
	if len(pools) == 0 {
		return check(id, Info, "No "+text.kind+" pool is "+text.usable)
	}
	return check(id, OK, fmt.Sprintf("%d %s pool(s) are online with free space", len(pools), text.kind))
}

// encryptionCheck says what a stolen disk gives away. The system disk holds the
// KeePass database, the identities and the logs, and no pool encryption covers it.
func (d *Doctor) encryptionCheck() Check {
	const id = "storage.encryption"
	cipher, err := d.storage().VolumeEncryption(d.cfg.Dataset)
	switch {
	case err != nil && d.lifecycle() == locked:
		return check(id, Info, "Dataset encryption is checked after unlocking the NAS").observed(MissingObservation)
	case err != nil:
		return check(id, Indeterminate, "The encryption of the NAS dataset is unknown").detail(err.Error())
	case cipher == "":
		return check(id, Info, "The NAS dataset is not encrypted: anyone who takes a data disk can read it")
	}
	return check(id, OK, "The NAS dataset is encrypted ("+cipher+"); this does not cover the system disk")
}

// datasetCheck separates a locked dataset, which is normal after a boot, from
// one that is missing or not mounted.
func (d *Doctor) datasetCheck() Check {
	const id = "storage.dataset"
	state, err := d.storage().VolumeState(d.cfg.Dataset)
	switch {
	case err != nil && d.lifecycle() == locked:
		return check(id, Info, "The NAS dataset is checked after unlocking the NAS").observed(MissingObservation)
	case errors.Is(err, storage.ErrAnswer):
		return check(id, Indeterminate, "The state of the NAS dataset is unknown").detail(err.Error())
	case err != nil:
		return check(id, Critical, "The NAS dataset cannot be read").detail(err.Error())
	case state.Locked:
		return check(id, Info, "The NAS dataset is locked").remediation("Unlock the NAS at /unlock/")
	case !state.Mounted:
		return check(id, Critical, "The NAS dataset is not mounted").detail(d.cfg.Dataset).
			remediation("Run nas-secrets activate")
	}
	return check(id, OK, "The NAS dataset is unlocked and mounted")
}

func (d *Doctor) updateCheck() Check {
	if state, err := d.operationState(); err == nil && osupdate.Running(state) {
		return check("update.recovery", Info, "A system update is running")
	}
	pending, err := osupdate.Unfinished(d.cfg.Update)
	reason := ""
	switch {
	case errors.Is(err, fs.ErrPermission):
		return check("update.recovery", Info, "Only root can see whether a system update waits for recovery").observed(MissingObservation)
	case err != nil:
		reason = err.Error()
	case pending == nil:
		return check("update.recovery", OK, "No system update waits for recovery")
	default:
		reason = pending.Reason
	}
	return check("update.recovery", Critical, "A system update was not completed or rolled back").detail(reason).
		remediation("Follow \"Failed Nix generation or deployment\" in the recovery guide")
}

func worse(a, b Status) Status {
	if severity[b] > severity[a] {
		return b
	}
	return a
}

func (d *Doctor) spaceCheck(path string) Check {
	id := "storage.system-disk"
	if path != "/" {
		id += strings.ReplaceAll(path, "/", ".")
	}
	available, err := d.freePercent(path)
	if err != nil {
		return check(id, Indeterminate, "Free space of "+path+" is unknown").detail(err.Error())
	}
	if available < systemDiskPercent {
		return check(id, Warning, fmt.Sprintf("%s has only %d%% free space", path, available)).
			remediation("Remove old generations with nix-collect-garbage, or enlarge the disk")
	}
	return check(id, OK, fmt.Sprintf("%s has %d%% free space", path, available))
}

func freePercent(path string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, err
	}
	return stat.Bavail * 100 / max(1, stat.Blocks), nil
}

// backupCheck reports every part of the backup that needs attention. A missing
// first start is information only while the appliance is new.
func (d *Doctor) backupCheck(status backupstatus.Status) Check {
	const id = "backup.runs"
	if status.Error != "" {
		return check(id, Warning, "Backup status is unavailable").detail(status.Error).observed(MissingObservation)
	}
	overdue := d.setupAge() > firstBackupDeadline
	// Neither a backup nor a replica was ever set up.
	unprotected := overdue && backuprule.Evidence(status.Evidence.Configured) == backuprule.No &&
		!slices.ContainsFunc(status.Rows, func(row backupstatus.Row) bool { return row.ID == "replication" })
	level, problems, waiting := OK, []string{}, []string{}
	// Only an old result: the runs that happened were good.
	onlyOld := true
	for _, row := range status.Rows {
		run := row.ID == "last-backup" || row.ID == "replication"
		// A backup that is too old or cannot clean up does not repair itself.
		blocked := row.State == "attention" && (row.ID == "backup-age" || row.ID == "cleanup")
		never := row.ID == "last-backup" && row.State == "unavailable" || row.ID == "replication" && status.LastReplication == nil
		text := row.Label + ": " + row.Summary
		old := row.ID == "backup-age" || run && row.State != "attention" && never && overdue
		switch {
		case blocked || unprotected && row.ID == "repository" || run && (row.State == "attention" || row.State != "ok" && never && overdue):
			level = Critical
			problems, onlyOld = append(problems, text), onlyOld && old
		case row.State == "attention":
			level = worse(level, Warning)
			problems, onlyOld = append(problems, text), false
		case run && row.State != "ok":
			waiting = append(waiting, text)
		}
	}
	switch {
	case len(problems) != 0:
		result := check(id, level, "The backup needs attention").detail(strings.Join(problems, "; ")).
			remediation("Open Hangar in Cockpit or run nas-backup-status status")
		if onlyOld {
			result = result.observed(StaleObservation)
		}
		return result
	case len(waiting) != 0:
		return check(id, Info, "A backup run has no result yet").detail(strings.Join(waiting, "; ")).observed(MissingObservation)
	}
	return check(id, OK, "The last backup and replication runs succeeded and are recent")
}

// alertsEvery is far above the minute after which nas-alert runs again.
const alertsEvery = 15 * time.Minute

// alertCheck finds out that nas-alert itself fails, which no alert can report. It says
// nothing while the NAS is locked and right after the unlock.
func (d *Doctor) alertCheck() []Check {
	const id = "services.alerts"
	age := func(path string) (time.Duration, bool) {
		info, err := os.Stat(path)
		if err != nil {
			return 0, false
		}
		return d.now().Sub(info.ModTime()), true
	}
	if success, found := age(d.cfg.AlertsWork); found && success < alertsEvery {
		return []Check{check(id, OK, "The NAS is measured and can send alerts")}
	}
	if unlocked, ready := age(d.cfg.Ready); !ready || unlocked < alertsEvery {
		return nil
	}
	return []Check{check(id, Critical, "The NAS cannot be measured or cannot send alerts").
		remediation("Read journalctl -u nas-alert-watch.service and -u ntfy-sh.service, and repair the cause")}
}

// cloudSyncChecks reports the tasks of nas.cloudSync. They are not in the area
// of the backup: a copy that follows every change is none.
func (d *Doctor) cloudSyncChecks() []Check {
	const id = "services.cloud-sync"
	tasks, err := cloudsync.ReadStatus(d.cfg.CloudSync, d.now())
	if err != nil {
		return []Check{check(id, Indeterminate, "The state of the cloud sync is unknown").detail(err.Error())}
	}
	if len(tasks) == 0 {
		return nil
	}
	var problems, waiting, good []string
	onlyOld := true
	for _, task := range tasks {
		text := task.Name + ": " + task.Detail
		switch task.Current {
		case backuprule.Yes:
			good = append(good, text)
		case backuprule.No:
			problems, onlyOld = append(problems, text), onlyOld && task.Old
		case backuprule.Unknown:
			waiting = append(waiting, text)
		}
	}
	switch {
	case len(problems) != 0:
		result := check(id, Critical, "A cloud sync task needs attention").detail(strings.Join(problems, "; ")).
			remediation("Repair the cause, then start nas-cloud-sync-TASK.service")
		if onlyOld {
			result = result.observed(StaleObservation)
		}
		return []Check{result}
	case len(waiting) != 0:
		return []Check{check(id, Info, "A cloud sync task has no result yet").detail(strings.Join(waiting, "; ")).observed(MissingObservation)}
	}
	return []Check{check(id, OK, "The last run of every cloud sync task succeeded").detail(strings.Join(good, "; "))}
}
