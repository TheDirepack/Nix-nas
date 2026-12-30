package backupstatus

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

type locationText struct{ state, summary, detail string }

var locationTexts = map[backuprule.Location]locationText{
	backuprule.Network: {"ok", "Off-pool", "Network {backend} repository."},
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
		"The repository is a relative path or has no destination.",
	},
	backuprule.ThisHost: {
		"attention", "This host",
		"The repository endpoint is this machine. It shares its fate with the appliance, so it is not an independent backup.",
	},
	backuprule.Unavailable: {"unavailable", "Unavailable", "The repository cannot be read."},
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
	// Name is its ID in Hangar.
	Name     string `json:"name"`
	Backend  string `json:"backend"`
	Location string `json:"location"`
	Error    string `json:"error,omitempty"`
}

// Status is the backup status report.
type Status struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Enabled bool   `json:"enabled"`
	// IndependentCopyConfigured says that a place for one was chosen, not that
	// anything is stored there. Evidence.Independent says that.
	IndependentCopyConfigured bool        `json:"independentCopyConfigured"`
	Jobs                      []JobReport `json:"jobs"`
	LastReplication           *Record     `json:"lastReplication"`
	LastRestoreVerification   *Record     `json:"lastRestoreVerification"`
	IndependentRestoreProven  bool        `json:"independentRestoreProven"`
	Evidence                  Evidence    `json:"evidence"`
	Rows                      []Row       `json:"rows"`
}

// Evidence answers each question about the system backup on its own: "yes",
// "no" or "unknown". Nothing that was not observed is "yes".
type Evidence struct {
	Configured  answer `json:"configured"`
	Successful  answer `json:"successful"`
	Current     answer `json:"current"`
	Independent answer `json:"independent"`
	// RestoreVerified is a restore on this host.
	RestoreVerified answer `json:"restoreVerified"`
	// ReplacementHostVerified is always unknown: only a drill can answer it.
	ReplacementHostVerified answer `json:"replacementHostVerified"`
}

type answer backuprule.Evidence

func (a answer) MarshalText() ([]byte, error) {
	switch backuprule.Evidence(a) {
	case backuprule.Yes:
		return []byte("yes"), nil
	case backuprule.No:
		return []byte("no"), nil
	case backuprule.Unknown:
	}
	return []byte("unknown"), nil
}

const (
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

func successful(record *Record, pending *Attempt) backuprule.Evidence {
	return backuprule.Successful(record != nil, pending != nil, record != nil && record.Result == "success")
}

// Current says whether the last run succeeded within maxAge.
func Current(record *Record, pending *Attempt, at time.Time, maxAge time.Duration) backuprule.Evidence {
	known, recent := false, false
	if record != nil {
		finished, ok := finishedAt(record)
		known, recent = ok && !finished.After(at), ok && at.Sub(finished) <= maxAge
	}
	return backuprule.Current(successful(record, pending), known, recent)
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

// Last returns the last result for the current destination, and the attempt of
// a later run that has no result.
func (r Runs) Last() (*Record, *Attempt) {
	// The writer publishes the result before removing the attempt. Read in the
	// opposite order and use the same result for correlation and reporting.
	attempt := readAttemptFunc(r)
	record := r.record()
	pending := unrecordedAttempt(attempt, record)
	if record == nil || record.Repository == nil ||
		!r.Hidden && (r.Destination == "" || *record.Repository != r.Destination) {
		return nil, pending
	}
	return record, pending
}

func runStatus(policy *Policy, name string) (*Record, *Attempt) {
	runs, err := policyRuns(policy, name)
	if err != nil {
		return nil, nil
	}
	return runs.Last()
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

func independentRow(state backuprule.Evidence) Row {
	const id, label = "independent-copy", "Independent copy"
	switch state {
	case backuprule.Yes:
		return Row{id, label, "ok", "Yes", "The repository or a current replica survives the loss of the managed pool and of the boot disk."}
	case backuprule.No:
		return Row{id, label, "attention", "No", "Neither the repository nor a current replica is outside the managed pool and the boot disk. " +
			"Add a repository on another machine or disk in Hangar, or repair the replication."}
	case backuprule.Unknown:
	}
	return Row{id, label, "unavailable", "Unknown", "It could not be determined where the copies are."}
}

// cleanupRow reports what an earlier run did not remove. A run that is still
// open has such entries by design and shows its tree, but not for longer than
// maxRunTime. No file means that nothing remains.
func cleanupRow(policy *Policy) *Row {
	const id, label = "cleanup", "Backup clean-up"
	path := policy.RuntimeState.String()
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	// A run writes the file until its data is ready. A tree that is still there
	// long after that belongs to a run that died.
	if _, treeErr := os.Lstat(policy.SourceTree.String()); treeErr == nil && err == nil && now().Sub(info.ModTime()) <= maxRunTime {
		return nil
	}
	var state struct {
		SchemaVersion int                                     `json:"schemaVersion"`
		Snapshots     []struct{ Dataset, Name string }        `json:"snapshots"`
		NativeDumps   []struct{ ArtifactPath, Source string } `json:"nativeDumps"`
	}
	raw, ok := readBounded(path, maxRuntimeStateBytes)
	if !ok || json.Unmarshal(raw, &state) != nil || state.SchemaVersion != 1 {
		return &Row{id, label, "attention", "Blocked",
			"The list of temporary snapshots in " + path + " cannot be read, so applications are not backed up. " +
				"Move the file away and run the backup again; it finds its old snapshots by name."}
	}
	var left []string
	for _, snapshot := range state.Snapshots {
		left = append(left, snapshot.Dataset+"@"+snapshot.Name)
	}
	for _, dump := range state.NativeDumps {
		left = append(left, "the dump of "+dump.Source)
	}
	if len(left) == 0 {
		return nil
	}
	return &Row{id, label, "attention", "Incomplete",
		"An earlier run left " + strings.Join(left, ", ") + ". The next run tries again. If it stays, " +
			"release the hold or remove the clone of the snapshot (zfs holds, zfs get clones), or look at the journal of the dump unit."}
}

// systemEvidence combines the jobs that store the data of the appliance.
type systemEvidence struct{ configured, successful, current, independent backuprule.Evidence }

// jobStatus adds the rows of all jobs.
func (status *Status) jobStatus(policy *Policy, mounts []Mount) systemEvidence {
	absent := systemEvidence{backuprule.No, backuprule.Unknown, backuprule.Unknown, backuprule.No}
	if !policy.Enabled {
		status.Rows = append(status.Rows, Row{"repository", "Backup repository", "attention", "Not configured",
			"The backup of the appliance is disabled (nas.backup.enable = false)."})
		return absent
	}
	jobs, unreadable := readJobs(policy)
	system := 0
	for _, job := range jobs {
		report := policy.report(job, mounts)
		if report.System {
			system++
		}
		status.Jobs = append(status.Jobs, report)
	}
	total := absent
	first := true
	for _, report := range status.Jobs {
		if !report.System {
			status.Rows = append(status.Rows, report.otherRow())
			continue
		}
		status.Rows = append(status.Rows, report.rows(system > 1)...)
		location := report.destination.location
		one := systemEvidence{backuprule.Configured(true, location), report.successful(), report.current(), backuprule.OffAppliance(location)}
		if first {
			total, first = one, false
			continue
		}
		total = systemEvidence{backuprule.Either(total.configured, one.configured), backuprule.Both(total.successful, one.successful),
			backuprule.Both(total.current, one.current), backuprule.Either(total.independent, one.independent)}
	}
	if system == 0 {
		status.Rows = append(status.Rows, Row{"repository", "Backup repository", "attention", "Not configured",
			"No enabled job stores the data of the appliance. Open Hangar in Cockpit, add a repository, choose it in the job " +
				"NAS and enable that job."})
	}
	if len(unreadable) != 0 {
		status.Rows = append(status.Rows, Row{"backup-jobs", "Backup jobs", "attention", "Unreadable",
			"These jobs of Hangar cannot be read: " + strings.Join(unreadable, ", ") + "."})
	}
	if row := cleanupRow(policy); row != nil {
		status.Rows = append(status.Rows, *row)
	}
	return total
}

// userFilesRow reports the best job that stores something of the managed
// storage. Only a recent copy in another place is a second copy.
func userFilesRow(policy *Policy, mounts []Mount) Row {
	const id, label = "user-files", "User files"
	jobs, _ := readJobs(policy)
	var best *Row
	for _, job := range jobs {
		if !job.reads(policy.StorageRoot.String()) {
			continue
		}
		report := policy.report(job, mounts)
		what := "The job " + job.Name + " stores directories of " + policy.StorageRoot.String()
		elsewhere := backuprule.OffAppliance(report.destination.location)
		var row Row
		switch {
		case elsewhere == backuprule.No:
			row = Row{id, label, "attention", "No second copy", what + ", but not in a place that survives the loss of the pool and of " +
				"the boot disk. Choose another repository in Hangar."}
		case report.current() == backuprule.No:
			row = Row{id, label, "attention", "Out of date", what + ", but its last run failed or its last complete backup is too old. " +
				"Look at the job in Hangar."}
		case backuprule.Both(elsewhere, report.current()) == backuprule.Yes:
			return Row{id, label, "ok", "Own job", what + ". Compare its list with your shares."}
		default:
			row = Row{id, label, "unavailable", "Unknown", what + ", but no complete backup into its present repository is known."}
		}
		if best == nil || best.State == "attention" && row.State != "attention" {
			best = &row
		}
	}
	if best != nil {
		return *best
	}
	return Row{id, label, "attention", "No second copy", "The shares and personal folders are not in the backup of the appliance. " +
		"Add a job for them in Hangar, or copy them with nas.zfsReplication."}
}

// BackupStatus returns separate configured, completed and restore-verified
// observations.
func BackupStatus(policy *Policy, mounts []Mount) Status {
	status := Status{Enabled: policy.Enabled, Jobs: []JobReport{}}
	system := status.jobStatus(policy, mounts)
	replica := backuprule.No
	if policy.ReplicationTarget != "" {
		var pending *Attempt
		status.LastReplication, pending = runStatus(policy, "replication")
		replica = Current(status.LastReplication, pending, now(), maxReplicationAge)
		row := runRow("replication", "ZFS replication", status.LastReplication,
			"nas.zfsReplication copies the managed dataset to another ZFS target. The last copy completed at", "", pending)
		status.Rows = append(status.Rows, outOfDate(row, status.LastReplication, maxReplicationAge,
			" Check why no later replication succeeded."))
	} else {
		status.Rows = append(status.Rows, userFilesRow(policy, mounts))
	}
	// The replication refuses a target in the pool of the NAS.
	status.IndependentCopyConfigured = system.independent == backuprule.Yes ||
		policy.ReplicationTarget != "" && !storageplanrule.InPool(policy.ReplicationTarget, policy.StoragePool)
	independent := backuprule.Either(system.independent, replica)
	status.Rows = append(status.Rows, independentRow(independent))
	verified := backuprule.Unknown
	if policy.RestoreVerification {
		var pending *Attempt
		status.LastRestoreVerification, pending = runStatus(policy, "restore-verify")
		verified = successful(status.LastRestoreVerification, pending)
		caveat := ""
		if verify := status.LastRestoreVerification; verify != nil {
			verified, ok := finishedAt(verify)
			if ok && slices.ContainsFunc(status.Jobs, func(job JobReport) bool { return job.System && job.completed.After(verified) }) {
				caveat = " Snapshots from later backups have not been restore-verified yet."
			}
		}
		status.Rows = append(status.Rows, runRow("restore-verification", "Restore verification", status.LastRestoreVerification,
			"The snapshot that was latest when verification started was restored and validated in "+
				"scratch storage on this host; verification finished at", caveat, pending))
	} else if policy.Enabled {
		status.Rows = append(status.Rows, Row{"restore-verification", "Restore verification", "attention", "Disabled",
			"Scheduled restore verification is disabled (nas.backup.restoreVerification.enable = false)."})
	}
	status.Rows = append(status.Rows, Row{"independent-restore", "Restore on another host", "unavailable", "Not proven",
		"The appliance cannot prove disaster recovery. Run the boot-device replacement drill. " +
			"Keep outside this NAS: the KeePass database and its master password, the password of each repository, and the " +
			"address and sign-in of its destination. Without them no backup can be opened on a new machine."})
	status.OK = system.current == backuprule.Yes && independent == backuprule.Yes
	status.Evidence = Evidence{
		Configured: answer(system.configured), Successful: answer(system.successful), Current: answer(system.current),
		Independent: answer(independent), RestoreVerified: answer(verified), ReplacementHostVerified: answer(backuprule.Unknown),
	}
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
