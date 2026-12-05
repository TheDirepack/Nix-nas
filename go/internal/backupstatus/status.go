package backupstatus

import (
	"fmt"
	"os"
	"strings"
	"time"
)

type locationText struct{ state, summary, detail string }

var locationTexts = map[string]locationText{
	"network":  {"ok", "Off-pool", "Network {backend} repository named by nas.backup.repositoryFile."},
	"off-pool": {"ok", "Off-pool", "Local repository on a filesystem outside the managed pool."},
	"same-pool": {
		"attention", "Same pool",
		"The repository is on the managed ZFS pool. It is rollback storage, not an independent backup.",
	},
	"system-disk": {
		"attention", "System disk",
		"The repository is on the root filesystem. It survives pool loss but not boot-device loss; " +
			"check that its intended disk is mounted.",
	},
	"volatile": {
		"attention", "Volatile",
		"The repository is on a memory-backed or pseudo filesystem and is lost at reboot.",
	},
	"unverified": {
		"attention", "Unverified",
		"The repository is a local path whose filesystem could not be determined.",
	},
	"invalid": {
		"attention", "Invalid",
		"The repository is a relative path, an unknown Restic backend, or a backend without a destination.",
	},
	"unavailable": {"unavailable", "Unavailable", "{error}"},
}

func row(id, label, state, summary, detail string) map[string]string {
	return map[string]string{"id": id, "label": label, "state": state, "summary": summary, "detail": detail}
}

// parseTimestamp ports datetime.fromisoformat for timezone-aware values;
// naive or malformed timestamps report false.
func parseTimestamp(record map[string]any, key string) (time.Time, bool) {
	text, ok := record[key].(string)
	if !ok {
		return time.Time{}, false
	}
	for _, separator := range []string{"T", " "} {
		for _, clock := range []string{"15:04:05", "15:04"} {
			for _, zone := range []string{"Z07:00", "Z0700", "Z07", "Z07:00:00"} {
				if parsed, err := time.Parse("2006-01-02"+separator+clock+zone, text); err == nil {
					return parsed, true
				}
			}
		}
	}
	return time.Time{}, false
}

func unrecordedAttempt(attempt, record map[string]any) map[string]any {
	if attempt == nil {
		return nil
	}
	runID, _ := attempt["runId"].(string)
	fingerprint, _ := attempt["repository"].(string)
	// A matching durable result also covers a crash before attempt removal.
	// Clock order cannot correlate runs, and legacy attempts have no unique ID.
	if record != nil && runID != "" && record["runId"] == runID && fingerprint != "" && record["repository"] == fingerprint {
		return nil
	}
	return attempt
}

func runStatus(policy *Policy, name, fingerprint string, haveFingerprint bool) (record, pending map[string]any) {
	// The writer publishes the result before removing the attempt. Read in the
	// opposite order and use the same result for correlation and reporting.
	attempt, _ := readAttemptFunc(policy, name)
	record, _ = ReadRecord(policy, name)
	pending = unrecordedAttempt(attempt, record)
	if record == nil || !haveFingerprint || record["repository"] != fingerprint {
		return nil, pending
	}
	return record, pending
}

func runRow(id, label string, record map[string]any, successText, caveat string, pending map[string]any) map[string]string {
	if pending != nil {
		return row(id, label, "unavailable", "Not recorded",
			fmt.Sprintf("A run started at %s has no recorded result. It is still running, or its "+
				"result could not be recorded; check the unit status and journal.", pending["startedAt"]))
	}
	if record == nil {
		return row(id, label, "unavailable", "No run recorded",
			"No completed run has been recorded for the current repository.")
	}
	finished := record["finishedAt"]
	if record["result"] == "success" {
		return row(id, label, "ok", "Succeeded", fmt.Sprintf("%s %s.%s", successText, finished, caveat))
	}
	return row(id, label, "attention", "Failed",
		fmt.Sprintf("The last run ended with result %s at %s. Inspect the unit journal.", record["result"], finished))
}

// BackupStatus returns separate configured, completed and restore-verified
// observations. The JSON shape matches the Python implementation key for key.
func BackupStatus(policy *Policy, mountinfo *string) map[string]any {
	rows := []map[string]string{}
	var repository map[string]string
	if policy.Enabled {
		repository = ConfiguredRepository(policy, mountinfo)
		text := locationTexts[repository["location"]]
		detail := strings.NewReplacer("{backend}", repository["backend"], "{error}", repository["error"]).Replace(text.detail)
		rows = append(rows, row("repository", "Restic repository", text.state, text.summary, detail))
	} else {
		rows = append(rows, row("repository", "Restic repository", "attention", "Not configured",
			"Restic recovery backup is disabled (nas.backup.enable = false)."))
	}
	resticIndependent := repository != nil && (repository["location"] == "network" || repository["location"] == "off-pool")
	independent := resticIndependent || policy.Replication
	if policy.Replication {
		rows = append(rows, row("replication", "ZFS replication", "ok", "Configured",
			"nas.zfsReplication copies the managed dataset to another ZFS target."))
	}
	var fingerprint string
	var haveFingerprint bool
	if policy.Enabled {
		fingerprint, haveFingerprint = RepositoryFingerprint(policy)
	}
	var lastBackup, backupPending map[string]any
	if policy.Enabled {
		lastBackup, backupPending = runStatus(policy, "backup", fingerprint, haveFingerprint)
		rows = append(rows, runRow("last-backup", "Last backup", lastBackup, "The last backup completed at", "", backupPending))
	}
	var lastVerify map[string]any
	if policy.RestoreVerification {
		var verifyPending map[string]any
		lastVerify, verifyPending = runStatus(policy, "restore-verify", fingerprint, haveFingerprint)
		caveat := ""
		if lastVerify != nil && lastBackup != nil && lastBackup["result"] == "success" {
			backupTime, backupOK := parseTimestamp(lastBackup, "finishedAt")
			verifyTime, verifyOK := parseTimestamp(lastVerify, "finishedAt")
			if backupOK && verifyOK && backupTime.After(verifyTime) {
				caveat = " Snapshots from later backups have not been restore-verified yet."
			}
		}
		rows = append(rows, runRow("restore-verification", "Restore verification", lastVerify,
			"The snapshot that was latest when verification started was restored and validated in "+
				"scratch storage on this host; verification finished at", caveat, verifyPending))
	} else if policy.Enabled {
		rows = append(rows, row("restore-verification", "Restore verification", "attention", "Disabled",
			"Scheduled restore verification is disabled (nas.backup.restoreVerification.enable = false)."))
	}
	rows = append(rows, row("independent-restore", "Independent restore", "unavailable", "Not proven",
		"The appliance cannot prove disaster recovery. Run the boot-device replacement drill with "+
			"independently stored KeePass material."))
	return map[string]any{
		"ok":                        independent && backupPending == nil && lastBackup != nil && lastBackup["result"] == "success",
		"enabled":                   policy.Enabled,
		"independentCopyConfigured": independent,
		"repository":                repository,
		"lastBackup":                lastBackup,
		"lastRestoreVerification":   lastVerify,
		"independentRestoreProven":  false,
		"rows":                      rows,
	}
}

// StatusFromEnvironment is the Cockpit overview status, with an explicit
// unavailable result when the policy cannot be loaded.
func StatusFromEnvironment() map[string]any {
	lookup := os.LookupEnv
	policy, err := LoadPolicy(environmentPath(lookup, PolicyEnv, DefaultPolicyPath))
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error(), "rows": []any{}}
	}
	var mountinfo *string
	if text, ok := ReadOptionalText(environmentPath(lookup, MountinfoEnv, DefaultMountinfoPath)); ok {
		mountinfo = &text
	}
	return BackupStatus(policy, mountinfo)
}

func environmentPath(lookup func(string) (string, bool), key, fallback string) string {
	if value, ok := lookup(key); ok {
		return value
	}
	return fallback
}
