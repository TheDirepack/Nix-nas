package nasdoctor

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
)

const (
	poolFullPercent   = 90
	systemDiskPercent = 10
)

// healthChecks looks at the running machine: pools, units, space and backups.
func (d *Doctor) healthChecks() []Check {
	return []Check{d.poolCheck(), d.unitCheck(), d.spaceCheck(), backupCheck(d.backup())}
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
	status, problems, pools := OK, []string{}, 0
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		pools++
		name, health := fields[0], fields[1]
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
	if status != OK {
		return check(id, status, "A ZFS pool needs attention").detail(strings.Join(problems, "; ")).
			remediation("Run zpool status -x and replace failing disks or free space")
	}
	if pools == 0 {
		return check(id, Info, "No ZFS pool is imported")
	}
	return check(id, OK, fmt.Sprintf("%d ZFS pool(s) are online with free space", pools))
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

func (d *Doctor) spaceCheck() Check {
	const id = "storage.system-disk"
	available, err := d.freePercent("/")
	if err != nil {
		return check(id, Indeterminate, "Free space of the system disk is unknown").detail(err.Error())
	}
	if available < systemDiskPercent {
		return check(id, Warning, fmt.Sprintf("The system disk has only %d%% free space", available)).
			remediation("Remove old generations with nix-collect-garbage, or enlarge the disk")
	}
	return check(id, OK, fmt.Sprintf("The system disk has %d%% free space", available))
}

func freePercent(path string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, err
	}
	return stat.Bavail * 100 / max(1, stat.Blocks), nil
}

// backupCheck reports the last backup and replication. A run that has not
// happened yet is information, because a new appliance waits for its first one.
func backupCheck(status backupstatus.Status) Check {
	const id = "backup.runs"
	if status.Error != "" {
		return check(id, Warning, "Backup status is unavailable").detail(status.Error)
	}
	result := check(id, OK, "The last backup and replication runs succeeded and are recent")
	runs := 0
	for _, row := range status.Rows {
		if row.ID != "last-backup" && row.ID != "replication" {
			continue
		}
		runs++
		switch {
		case row.State == "attention":
			return check(id, Warning, row.Label+": "+row.Summary).detail(row.Detail)
		case row.State != "ok":
			result = check(id, Info, row.Label+": "+row.Summary).detail(row.Detail)
		}
	}
	if runs == 0 {
		return check(id, Info, "No backup or replication is configured").
			remediation("Set nas.backup or nas.zfsReplication")
	}
	return result
}
