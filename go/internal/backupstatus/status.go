package backupstatus

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
)

type locationText struct{ state, summary, detail string }

var locationTexts = map[backuprule.Location]locationText{
	backuprule.Network: {"ok", "Off-pool", "Network {backend} repository named by nas.backup.repositoryFile."},
	backuprule.OffPool: {"ok", "Off-pool", "Local repository on a filesystem outside the managed pool."},
	backuprule.SamePool: {
		"attention", "Same pool",
		"The repository is on the managed ZFS pool. It is rollback storage, not an independent backup.",
	},
	backuprule.SystemDisk: {
		"attention", "System disk",
		"The repository is on the root filesystem. It survives pool loss but not boot-device loss; " +
			"check that its intended disk is mounted.",
	},
	backuprule.Volatile: {
		"attention", "Volatile",
		"The repository is on a memory-backed or pseudo filesystem and is lost at reboot.",
	},
	backuprule.Unverified: {
		"attention", "Unverified",
		"The repository is a local path whose filesystem could not be determined.",
	},
	backuprule.Invalid: {
		"attention", "Invalid",
		"The repository is a relative path, an unknown Restic backend, or a backend without a destination.",
	},
	backuprule.ThisHost: {
		"attention", "This host",
		"The repository endpoint is this machine. It shares its fate with the appliance, so it is not an independent backup.",
	},
	backuprule.Unavailable: {"unavailable", "Unavailable", "{error}"},
}

// Row is one observation of the Cockpit backup card.
type Row struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	State   string `json:"state"`
	Summary string `json:"summary"`
	Detail  string `json:"detail"`
}

// RepositoryReport is the repository classification without its string.
type RepositoryReport struct {
	Source   string `json:"source"`
	Backend  string `json:"backend"`
	Location string `json:"location"`
	Error    string `json:"error,omitempty"`
}

// Status is the backup status report.
type Status struct {
	OK                        bool              `json:"ok"`
	Error                     string            `json:"error,omitempty"`
	Enabled                   bool              `json:"enabled"`
	IndependentCopyConfigured bool              `json:"independentCopyConfigured"`
	Repository                *RepositoryReport `json:"repository"`
	LastBackup                *Record           `json:"lastBackup"`
	LastReplication           *Record           `json:"lastReplication"`
	LastRestoreVerification   *Record           `json:"lastRestoreVerification"`
	IndependentRestoreProven  bool              `json:"independentRestoreProven"`
	Rows                      []Row             `json:"rows"`
}

const (
	// The backup runs daily. Three missed runs mean that nothing starts it.
	maxBackupAge = 72 * time.Hour
	// The operator sets the replication schedule; this accepts a weekly one.
	maxReplicationAge = 8 * 24 * time.Hour
	// A hung upload never fails and blocks the runs after it.
	maxRunTime = 48 * time.Hour
)

var now = time.Now

func stale(record *Record, maxAge time.Duration) bool {
	finished, ok := finishedAt(record)
	return !ok || now().Sub(finished) > maxAge
}

// current reports whether the last run is known, finished, successful and recent.
func current(record *Record, pending *Attempt, maxAge time.Duration) bool {
	return pending == nil && record != nil && record.Result == "success" && !stale(record, maxAge)
}

func finishedAt(record *Record) (time.Time, bool) {
	parsed, err := time.Parse(time.RFC3339, record.FinishedAt)
	return parsed, err == nil
}

func unrecordedAttempt(attempt *Attempt, record *Record) *Attempt {
	if attempt == nil {
		return nil
	}
	// A matching durable result also covers a crash before attempt removal.
	// Clock order cannot correlate runs, and an attempt without a run ID or
	// repository cannot be matched.
	if record != nil && attempt.RunID != "" && record.RunID == attempt.RunID && attempt.Repository != nil &&
		record.Repository != nil && *record.Repository == *attempt.Repository {
		return nil
	}
	return attempt
}

func runStatus(policy *Policy, name string) (*Record, *Attempt) {
	fingerprint, haveFingerprint := destinationFingerprint(policy, name)
	// The writer publishes the result before removing the attempt. Read in the
	// opposite order and use the same result for correlation and reporting.
	attempt, _ := readAttemptFunc(policy, name)
	record, _ := ReadRecord(policy, name)
	pending := unrecordedAttempt(attempt, record)
	if record == nil || !haveFingerprint || record.Repository == nil || *record.Repository != fingerprint {
		return nil, pending
	}
	return record, pending
}

func runRow(id, label string, record *Record, successText, caveat string, pending *Attempt) Row {
	if pending != nil {
		if started, err := time.Parse(time.RFC3339, pending.StartedAt); err == nil && now().Sub(started) > maxRunTime {
			return Row{id, label, "attention", "Not finished",
				fmt.Sprintf("A run started at %s has no result. Check the unit status and journal.", pending.StartedAt)}
		}
		return Row{id, label, "unavailable", "Not recorded",
			fmt.Sprintf("A run started at %s has no recorded result. It is still running, or its "+
				"result could not be recorded; check the unit status and journal.", pending.StartedAt)}
	}
	if record == nil {
		return Row{id, label, "unavailable", "No run recorded",
			"No completed run has been recorded for the current repository."}
	}
	if record.Result == "success" {
		return Row{id, label, "ok", "Succeeded", fmt.Sprintf("%s %s.%s", successText, record.FinishedAt, caveat)}
	}
	return Row{id, label, "attention", "Failed",
		fmt.Sprintf("The last run ended with result %s at %s. Inspect the unit journal.", record.Result, record.FinishedAt)}
}

// outOfDate marks the row of a successful run that is too old.
func outOfDate(row Row, record *Record, maxAge time.Duration, detail string) Row {
	if row.State == "ok" && stale(record, maxAge) {
		row.State, row.Summary = "attention", "Out of date"
		row.Detail += detail
	}
	return row
}

// BackupStatus returns separate configured, completed and restore-verified
// observations.
func BackupStatus(policy *Policy, mounts []Mount) Status {
	status := Status{Enabled: policy.Enabled}
	resticIndependent := false
	if policy.Enabled {
		repository := ConfiguredRepository(policy, mounts)
		text := locationTexts[repository.Location]
		detail := strings.NewReplacer("{backend}", repository.Backend, "{error}", repository.Error).Replace(text.detail)
		status.Rows = append(status.Rows, Row{"repository", "Restic repository", text.state, text.summary, detail})
		status.Repository = &RepositoryReport{repository.Source, repository.Backend, locationNames[repository.Location], repository.Error}
		resticIndependent = backuprule.Independent(repository.Location)
	} else {
		status.Rows = append(status.Rows, Row{"repository", "Restic repository", "attention", "Not configured",
			"Restic recovery backup is disabled (nas.backup.enable = false)."})
	}
	replicationCurrent := false
	if policy.ReplicationTarget != "" {
		var pending *Attempt
		status.LastReplication, pending = runStatus(policy, "replication")
		replicationCurrent = current(status.LastReplication, pending, maxReplicationAge)
		row := runRow("replication", "ZFS replication", status.LastReplication,
			"nas.zfsReplication copies the managed dataset to another ZFS target. The last copy completed at", "", pending)
		status.Rows = append(status.Rows, outOfDate(row, status.LastReplication, maxReplicationAge,
			" Check why no later replication succeeded."))
	}
	if policy.ReplicationTarget == "" {
		status.Rows = append(status.Rows, Row{"user-files", "User files", "attention", "No second copy",
			"The shares and personal folders are not in the Restic backup. Only nas.zfsReplication copies them."})
	}
	status.IndependentCopyConfigured = resticIndependent || policy.ReplicationTarget != ""
	backupCurrent := false
	if policy.Enabled {
		var pending *Attempt
		status.LastBackup, pending = runStatus(policy, "backup")
		backupCurrent = current(status.LastBackup, pending, maxBackupAge)
		row := runRow("last-backup", "Last backup", status.LastBackup, "The last backup completed at", "", pending)
		status.Rows = append(status.Rows, outOfDate(row, status.LastBackup, maxBackupAge,
			" Backups are scheduled daily; check why no later run succeeded."))
	}
	if policy.RestoreVerification {
		var verifyPending *Attempt
		status.LastRestoreVerification, verifyPending = runStatus(policy, "restore-verify")
		caveat := ""
		if verify, backup := status.LastRestoreVerification, status.LastBackup; verify != nil && backup != nil && backup.Result == "success" {
			backupTime, backupOK := finishedAt(backup)
			verifyTime, verifyOK := finishedAt(verify)
			if backupOK && verifyOK && backupTime.After(verifyTime) {
				caveat = " Snapshots from later backups have not been restore-verified yet."
			}
		}
		status.Rows = append(status.Rows, runRow("restore-verification", "Restore verification", status.LastRestoreVerification,
			"The snapshot that was latest when verification started was restored and validated in "+
				"scratch storage on this host; verification finished at", caveat, verifyPending))
	} else if policy.Enabled {
		status.Rows = append(status.Rows, Row{"restore-verification", "Restore verification", "attention", "Disabled",
			"Scheduled restore verification is disabled (nas.backup.restoreVerification.enable = false)."})
	}
	status.Rows = append(status.Rows, Row{"independent-restore", "Independent restore", "unavailable", "Not proven",
		"The appliance cannot prove disaster recovery. Run the boot-device replacement drill with " +
			"independently stored KeePass material."})
	status.OK = backupCurrent && (resticIndependent || replicationCurrent)
	return status
}

// ReadMountinfo parses the mount table at path; nil when it is unreadable.
func ReadMountinfo(path string) []Mount {
	raw, ok := readBounded(path, maxMountinfoBytes)
	if !ok {
		return nil
	}
	return ParseMountinfo(string(raw))
}

// StatusFromEnvironment is the Cockpit overview status, with an explicit
// unavailable result when the policy cannot be loaded.
func StatusFromEnvironment() Status {
	policy, err := LoadPolicy(environmentPath(os.LookupEnv, PolicyEnv, DefaultPolicyPath))
	if err != nil {
		return Status{Error: err.Error(), Rows: []Row{}}
	}
	return BackupStatus(policy, ReadMountinfo(environmentPath(os.LookupEnv, MountinfoEnv, DefaultMountinfoPath)))
}

func environmentPath(lookup func(string) (string, bool), key, fallback string) string {
	if value, ok := lookup(key); ok {
		return value
	}
	return fallback
}
