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
	LastRestoreVerification   *Record           `json:"lastRestoreVerification"`
	IndependentRestoreProven  bool              `json:"independentRestoreProven"`
	Rows                      []Row             `json:"rows"`
}

// The backup runs daily. Three missed runs mean that nothing starts it.
const maxBackupAge = 72 * time.Hour

var now = time.Now

func staleBackup(record *Record) bool {
	if record == nil || record.Result != "success" {
		return false
	}
	finished, ok := finishedAt(record)
	return !ok || now().Sub(finished) > maxBackupAge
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

func runStatus(policy *Policy, name, fingerprint string, haveFingerprint bool) (*Record, *Attempt) {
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
	status.IndependentCopyConfigured = resticIndependent || policy.Replication
	if policy.Replication {
		status.Rows = append(status.Rows, Row{"replication", "ZFS replication", "ok", "Configured",
			"nas.zfsReplication copies the managed dataset to another ZFS target."})
	}
	var fingerprint string
	var haveFingerprint bool
	var backupPending *Attempt
	if policy.Enabled {
		fingerprint, haveFingerprint = RepositoryFingerprint(policy)
		status.LastBackup, backupPending = runStatus(policy, "backup", fingerprint, haveFingerprint)
		row := runRow("last-backup", "Last backup", status.LastBackup, "The last backup completed at", "", backupPending)
		if backupPending == nil && staleBackup(status.LastBackup) {
			row.State, row.Summary = "attention", "Out of date"
			row.Detail += " Backups are scheduled daily; check why no later run succeeded."
		}
		status.Rows = append(status.Rows, row)
	}
	if policy.RestoreVerification {
		var verifyPending *Attempt
		status.LastRestoreVerification, verifyPending = runStatus(policy, "restore-verify", fingerprint, haveFingerprint)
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
	status.OK = status.IndependentCopyConfigured && backupPending == nil && status.LastBackup != nil && status.LastBackup.Result == "success" &&
		!staleBackup(status.LastBackup)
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
