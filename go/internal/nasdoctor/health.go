package nasdoctor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/cloudsync"
	"github.com/TheDirepack/Nix-nas/go/internal/osupdate"
)

const (
	poolFullPercent   = 90
	systemDiskPercent = 10
	// The longest schedule that the backup status accepts is a weekly one.
	firstBackupDeadline = 8 * 24 * time.Hour
)

// setupAge is the time since the first-run setup finished; zero before that.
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
	result, err := d.run(argv, "", 30*time.Second)
	if err != nil {
		return "", err
	}
	if result.ReturnCode != 0 {
		return "", fmt.Errorf("%s: exit status %d: %s", argv[0], result.ReturnCode, strings.TrimSpace(result.Stderr))
	}
	return strings.TrimSpace(result.Stdout), nil
}

func (d *Doctor) poolCheck() Check {
	const id = "storage.pools"
	out, err := d.output("zpool", "list", "-H", "-o", "name,health,capacity")
	if err != nil {
		return check(id, Indeterminate, "ZFS pools cannot be inspected").detail(err.Error())
	}
	status, problems, pools, found := OK, []string{}, 0, false
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		pools++
		name, health := fields[0], fields[1]
		found = found || name == d.cfg.Pool
		switch health {
		case "ONLINE":
		case "DEGRADED":
			status = worse(status, Warning)
			problems = append(problems, name+" is "+health)
		default:
			status = worse(status, Critical)
			problems = append(problems, name+" is "+health)
		}
		if used, err := strconv.Atoi(strings.TrimSuffix(fields[2], "%")); err == nil && used >= poolFullPercent {
			status = worse(status, Warning)
			problems = append(problems, fmt.Sprintf("%s is %d%% full", name, used))
		}
	}
	if d.cfg.Pool != "" && !found && d.setupAge() > 0 {
		status = Critical
		problems = append(problems, d.cfg.Pool+" is not imported")
	}
	if status != OK {
		return check(id, status, "A ZFS pool needs attention").detail(strings.Join(problems, "; ")).
			remediation("Run zpool status -x and replace failing disks or free space")
	}
	if pools == 0 {
		return check(id, Info, "No ZFS pool is imported")
	}
	return check(id, OK, fmt.Sprintf("%d ZFS pool(s) are online with free space", pools))
}

// encryptionCheck says what a stolen disk gives away. The system disk holds the
// KeePass database, the identities and the logs, and ZFS never encrypts it.
func (d *Doctor) encryptionCheck() Check {
	const id = "storage.encryption"
	out, err := d.output("zfs", "get", "-H", "-o", "value", "encryption", d.cfg.Dataset)
	switch {
	case err != nil:
		return check(id, Indeterminate, "The encryption of the NAS dataset is unknown").detail(err.Error())
	case out == "off":
		return check(id, Info, "The NAS dataset is not encrypted: anyone who takes a data disk can read it")
	}
	return check(id, OK, "The NAS dataset is encrypted ("+out+"); this does not cover the system disk")
}

// datasetCheck separates a locked dataset, which is normal after a boot, from
// one that is missing or not mounted.
func (d *Doctor) datasetCheck() Check {
	const id = "storage.dataset"
	out, err := d.output("zfs", "get", "-H", "-o", "value", "mounted,keystatus", d.cfg.Dataset)
	values := strings.Fields(out)
	switch {
	case err != nil:
		return check(id, Critical, "The NAS dataset cannot be read").detail(err.Error())
	case len(values) != 2:
		return check(id, Indeterminate, "The state of the NAS dataset is unknown").detail(out)
	case values[1] == "unavailable":
		return check(id, Info, "The NAS dataset is locked").remediation("Unlock the NAS at /unlock/")
	case values[0] != "yes":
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

func (d *Doctor) unitCheck() Check {
	const id = "runtime.failed-units"
	out, err := d.output("systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "--full")
	if err != nil {
		return check(id, Indeterminate, "systemd units cannot be inspected").detail(err.Error())
	}
	var failed []string
	for line := range strings.Lines(out) {
		if fields := strings.Fields(line); len(fields) > 0 {
			failed = append(failed, fields[0])
		}
	}
	if len(failed) != 0 {
		return check(id, Warning, fmt.Sprintf("%d systemd unit(s) failed", len(failed))).detail(strings.Join(failed, ", ")).
			remediation("Read journalctl -u UNIT, then restart the unit")
	}
	return check(id, OK, "No systemd unit is in the failed state")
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
// first run is information only while the appliance is new.
func (d *Doctor) backupCheck(status backupstatus.Status) Check {
	const id = "backup.runs"
	if status.Error != "" {
		return check(id, Warning, "Backup status is unavailable").detail(status.Error).observed(MissingObservation)
	}
	overdue := d.setupAge() > firstBackupDeadline
	level, problems, waiting := OK, []string{}, []string{}
	// Only an old result: the runs that happened were good.
	onlyOld := true
	for _, row := range status.Rows {
		run := row.ID == "last-backup" || row.ID == "replication"
		// A backup that is too old or cannot clean up does not repair itself.
		blocked := row.State == "attention" && (row.ID == "backup-age" || row.ID == "cleanup")
		never := row.ID == "last-backup" && status.LastBackup == nil || row.ID == "replication" && status.LastReplication == nil
		text := row.Label + ": " + row.Summary
		old := row.ID == "backup-age" || run && row.State != "attention" && never && overdue
		switch {
		case blocked || run && (row.State == "attention" || row.State != "ok" && never && overdue):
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
			remediation("See Backups in Cockpit or run nas-backup-status")
		if onlyOld {
			result = result.observed(StaleObservation)
		}
		return result
	case len(waiting) != 0:
		return check(id, Info, "A backup run has no result yet").detail(strings.Join(waiting, "; ")).observed(MissingObservation)
	}
	return check(id, OK, "The last backup and replication runs succeeded and are recent")
}

// cloudSyncChecks reports the tasks of nas.cloudSync. They are not in the area
// of the backup: a copy that follows every change is none.
func (d *Doctor) cloudSyncChecks() []Check {
	const id = "services.cloud-sync"
	tasks, err := cloudsync.ReadStatus(d.cfg.CloudSync, time.Now())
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
