package backupstatus

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
)

// Hangar owns its jobs, repositories and records. This file only reads them:
// jobs/ID.json and repos/ID.json below its configuration, and ID.json in its
// state directory.

// backupJob is a job of Hangar. A field that this program does not use may have
// any form, because the page can add more.
type backupJob struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Repo     string         `json:"repo"`
	Enabled  *bool          `json:"enabled"`
	Sources  []backupSource `json:"sources"`
	Schedule struct {
		Calendar calendars `json:"calendar"`
	} `json:"schedule"`
}

type backupSource struct {
	Kind  string   `json:"kind"`
	Paths []string `json:"paths"`
}

// calendars is one expression of systemd or a list of them.
type calendars []string

func (c *calendars) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*c = calendars{one}
		return nil
	}
	var several []string
	err := json.Unmarshal(raw, &several)
	*c = several
	return err
}

func (job backupJob) enabled() bool { return job.Enabled == nil || *job.Enabled }

// reads reports whether the job stores something at or below directory, or a
// directory that holds it.
func (job backupJob) reads(directory string) bool {
	return slices.ContainsFunc(job.Sources, func(source backupSource) bool {
		return (source.Kind == "" || source.Kind == "filesystem") && slices.ContainsFunc(source.Paths, func(path string) bool {
			clean := filepath.Clean(path)
			return backuprule.Beneath(directory, clean) || backuprule.Beneath(clean, directory)
		})
	})
}

// holdsSystem reports whether the job stores everything that the appliance
// prepares, and not only a part of it.
func (job backupJob) holdsSystem(tree string) bool {
	return slices.ContainsFunc(job.Sources, func(source backupSource) bool {
		return (source.Kind == "" || source.Kind == "filesystem") && slices.ContainsFunc(source.Paths, func(path string) bool {
			return filepath.Clean(path) == tree
		})
	})
}

func hangarID(value string) bool {
	return backuprule.PermanentName(backuprule.Repositories, value+".json")
}

// readJobs returns the enabled jobs, and the names of the files that cannot be
// read. A missing directory means that there is none.
func readJobs(policy *Policy) (jobs []backupJob, unreadable []string) {
	directory := filepath.Join(policy.HangarConfiguration.String(), "jobs")
	entries, err := os.ReadDir(directory)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			unreadable = append(unreadable, directory)
		}
		return nil, unreadable
	}
	for _, entry := range entries {
		id, isJob := strings.CutSuffix(entry.Name(), ".json")
		if !isJob || !hangarID(id) {
			continue
		}
		var job backupJob
		raw, ok := readBounded(filepath.Join(directory, entry.Name()), maxRecordBytes)
		if !ok || json.Unmarshal(raw, &job) != nil {
			unreadable = append(unreadable, entry.Name())
			continue
		}
		job.ID = id
		if job.Name == "" {
			job.Name = id
		}
		if job.enabled() {
			jobs = append(jobs, job)
		}
	}
	return jobs, unreadable
}

// SystemJobs returns the enabled jobs that store what the appliance prepares.
func SystemJobs(policy *Policy) []string {
	var ids []string
	jobs, _ := readJobs(policy)
	for _, job := range jobs {
		if job.holdsSystem(policy.SourceTree.String()) {
			ids = append(ids, job.ID)
		}
	}
	return ids
}

// repositoryFile holds the fields of a repository that name its place.
type repositoryFile struct {
	Kind      string `json:"kind"`
	Path      string `json:"path"`
	User      string `json:"user"`
	Host      string `json:"host"`
	URL       string `json:"url"`
	Endpoint  string `json:"endpoint"`
	Bucket    string `json:"bucket"`
	Container string `json:"container"`
	Remote    string `json:"remote"`
	Prefix    string `json:"prefix"`
}

func joined(scheme, name, prefix string) string {
	if prefix == "" {
		return scheme + ":" + name
	}
	return scheme + ":" + name + ":" + prefix
}

// reference is the name that Restic gets. It must be the one that hangar-run
// builds, because the record of a run holds its digest.
func (r repositoryFile) reference() (string, bool) {
	switch r.Kind {
	case "", "local":
		return r.Path, r.Path != ""
	case "sftp":
		user := ""
		if r.User != "" {
			user = r.User + "@"
		}
		return "sftp:" + user + r.Host + ":" + r.Path, r.Host != ""
	case "rest":
		return "rest:" + r.URL, r.URL != ""
	case "s3":
		address := "s3:" + r.Endpoint + "/" + r.Bucket
		if r.Prefix != "" {
			address += "/" + r.Prefix
		}
		return address, r.Endpoint != "" && r.Bucket != ""
	case "b2", "gs":
		return joined(r.Kind, r.Bucket, r.Prefix), r.Bucket != ""
	case "azure":
		return joined(r.Kind, r.Container, r.Prefix), r.Container != ""
	case "rclone":
		return "rclone:" + r.Remote + ":" + r.Prefix, r.Remote != ""
	}
	return "", false
}

// secretsShown is replaced by tests.
var secretsShown = showsSecrets

// showsSecrets reports whether the directory is the file system that shows the
// secrets while the NAS is unlocked.
func showsSecrets(directory string) bool {
	var state unix.Statfs_t
	return unix.Statfs(directory, &state) == nil && state.Type == unix.FUSE_SUPER_MAGIC
}

// withoutLogin is what hangar-run hashes of a reference. It follows LOGIN_RE there. The
// login ends at the last @ before the path: a later one belongs to the path. Only when
// the port is no number is that a password with a slash that was not escaped.
func withoutLogin(reference string) string {
	scheme, address, found := strings.Cut(reference, "://")
	if !found || strings.Contains(scheme, "/") {
		return reference
	}
	authority := address
	if end := strings.IndexAny(address, "/?#"); end >= 0 {
		authority = address[:end]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		return scheme + "://" + address[at+1:]
	}
	user, port, hasPort := strings.Cut(authority, ":")
	if hasPort && !strings.Contains(user, "[") && strings.Trim(port, "0123456789") != "" {
		return scheme + "://" + address[strings.LastIndex(address, "@")+1:]
	}
	return reference
}

// destination is where a job stores its snapshots.
type destination struct {
	backend  string
	location backuprule.Location
	problem  string
	// identity is what the records of hangar-run hold. It is empty when the
	// repository cannot be read.
	identity string
	// hidden is true while nothing can be read, such as on a locked NAS.
	hidden    bool
	accessErr error
}

func (policy *Policy) destination(id string, mounts []Mount) destination {
	unknown := destination{backend: "unknown", location: backuprule.Unavailable}
	directory := filepath.Join(policy.HangarConfiguration.String(), "repos")
	switch {
	case id == "":
		unknown.location, unknown.problem = backuprule.Invalid, "The job has no repository. Choose one in Hangar."
		return unknown
	case !hangarID(id):
		unknown.location, unknown.problem = backuprule.Invalid, "The job names an invalid repository."
		return unknown
	case !secretsShown(directory):
		if _, err := os.Stat(directory); errors.Is(err, fs.ErrPermission) {
			return inaccessibleRepository(unknown, err)
		}
		unknown.hidden = true
		unknown.problem = "The repositories can be read only while the NAS is unlocked and nas-backup-secrets.service runs."
		return unknown
	}
	raw, err := readBoundedFile(filepath.Join(directory, id+".json"), maxRecordBytes)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return inaccessibleRepository(unknown, err)
	case errors.Is(err, fs.ErrNotExist):
		unknown.location, unknown.problem = backuprule.Invalid, "The repository "+id+" does not exist. Choose another one in Hangar."
		return unknown
	}
	var file repositoryFile
	if err != nil || json.Unmarshal(raw, &file) != nil {
		unknown.problem = "The definition of the repository " + id + " cannot be read."
		return unknown
	}
	reference, ok := file.reference()
	if !ok {
		unknown.location, unknown.problem = backuprule.Invalid, "The repository "+id+" is incomplete. Edit it in Hangar."
		return unknown
	}
	classified := Classify(reference, policy.StoragePool, policy.StorageRoot.String(), mounts, nil)
	sum := sha256.Sum256([]byte(withoutLogin(reference)))
	result := destination{backend: classified.Backend, location: classified.Location, identity: id + ":" + hex.EncodeToString(sum[:])}
	if file.Kind == "rclone" && policy.remoteIsHere(file.Remote) {
		result.location = backuprule.ThisHost
	}
	if _, err := os.Stat(filepath.Join(directory, id+".key")); err != nil {
		switch {
		case errors.Is(err, fs.ErrPermission):
			return inaccessibleRepository(unknown, err)
		case errors.Is(err, fs.ErrNotExist):
			result.location, result.problem = backuprule.Invalid, "The password of the repository "+id+" is missing. Enter it again in Hangar."
		default:
			result.location, result.problem = backuprule.Unavailable, "The password file of the repository "+id+" cannot be inspected."
		}
	}
	return result
}

func inaccessibleRepository(place destination, err error) destination {
	place.problem = "Permission denied reading the repository configuration."
	place.accessErr = err
	return place
}

// remoteIsHere reports whether rclone keeps the files of a remote on this
// machine. A remote that is built on another one is not followed.
func (policy *Policy) remoteIsHere(remote string) bool {
	raw, ok := readBounded(policy.RcloneConfiguration.String(), maxPolicyBytes*4)
	if !ok {
		return false
	}
	inside := false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inside = line == "["+remote+"]"
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !inside {
			continue
		}
		switch key {
		case "type":
			if value == "local" {
				return true
			}
		case "host", "url", "endpoint":
			if targetsThisHost("", value) {
				return true
			}
		}
	}
	return false
}

// runFile is the record that hangar-run writes after each run.
type runFile struct {
	Status       string       `json:"status"`
	Kind         string       `json:"kind"`
	Repository   string       `json:"repository"`
	Finished     float64      `json:"finished"`
	LastComplete *completeRun `json:"last_complete"`
}

type completeRun struct {
	Finished   float64 `json:"finished"`
	Repository string  `json:"repository"`
}

func epoch(seconds float64) time.Time {
	if math.IsNaN(seconds) || seconds <= 0 || seconds > math.MaxInt32*8 {
		return time.Time{}
	}
	return time.Unix(int64(seconds), 0).UTC()
}

// JobReport is what is known about one job, without its repository string.
type JobReport struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// System says that the job stores what the appliance prepares.
	System     bool             `json:"system"`
	Repository RepositoryReport `json:"repository"`
	// Result is the status that hangar-run recorded for the last run into this
	// repository. It is empty when there is none.
	Result     string `json:"result"`
	FinishedAt string `json:"finishedAt"`
	// CompletedAt is the last complete snapshot.
	CompletedAt string `json:"completedAt"`

	destination destination
	maxAge      time.Duration
	completed   time.Time
	stopped     bool
	// cause is a known reason of a failed run, as a sentence.
	cause string
}

// failureCauses explains the kinds of failure of hangar-run that an
// administrator repairs in Hangar.
var failureCauses = map[string]string{
	"WRONG_PASSWORD": " The password of the repository in Hangar is wrong.",
	"REPO_MISSING":   " The repository does not exist at its place, or was never initialised.",
	"REPO_LOCKED":    " Another program locks the repository.",
	"AUTH_EXPIRED":   " The sign-in to the storage provider has expired.",
	"HOOK_FAILED":    " The command that prepares the data failed.",
}

func (policy *Policy) report(job backupJob, mounts []Mount) JobReport {
	place := policy.destination(job.Repo, mounts)
	report := JobReport{ID: job.ID, Name: job.Name, System: job.holdsSystem(policy.SourceTree.String()),
		Repository:  RepositoryReport{Name: job.Repo, Backend: place.backend, Location: locationNames[place.location], Error: place.problem},
		destination: place, maxAge: maxAge(job.Schedule.Calendar)}
	var run runFile
	raw, ok := readBounded(filepath.Join(policy.HangarState.String(), job.ID+".json"), maxPolicyBytes*4)
	if !ok || json.Unmarshal(raw, &run) != nil {
		return report
	}
	matches := func(repository string) bool {
		if place.hidden {
			return strings.HasPrefix(repository, job.Repo+":")
		}
		return place.identity != "" && repository == place.identity
	}
	if matches(run.Repository) && run.Status != "" {
		report.Result, report.FinishedAt = run.Status, timestamp(epoch(run.Finished))
		report.stopped = run.Status == "failed" && run.Kind == "CANCELLED"
		report.cause = failureCauses[run.Kind]
	}
	if complete := run.LastComplete; complete != nil && matches(complete.Repository) {
		if finished := epoch(complete.Finished); !finished.IsZero() {
			report.completed, report.CompletedAt = finished, timestamp(finished)
		}
	}
	return report
}

// successful treats a run that the lock or an administrator stopped as no
// result: what counts then is the last complete one.
func (report JobReport) successful() backuprule.Evidence {
	recorded := report.Result != "" && !report.stopped || !report.completed.IsZero()
	return backuprule.Successful(recorded, false, report.stopped || completeResult(report.Result))
}

func (report JobReport) current() backuprule.Evidence {
	at := now()
	known := !report.completed.IsZero() && !report.completed.After(at)
	return backuprule.Current(report.successful(), known, at.Sub(report.completed) <= report.maxAge)
}

// completeResult reports whether the snapshot of the run is complete. A
// clean-up of old snapshots that failed is reported on its own.
func completeResult(result string) bool {
	return result == "ok" || result == "prune-failed" || result == "size-limit-exceeded"
}

const day = 24 * time.Hour

// maxAge is how old the last complete backup may be. It leaves room for two
// missed runs of a daily job and one day for a job that runs less often.
func maxAge(calendar []string) time.Duration {
	shortest := time.Duration(0)
	for _, expression := range calendar {
		if limit := maxCalendarAge(strings.ToLower(strings.TrimSpace(expression))); shortest == 0 || limit < shortest {
			shortest = limit
		}
	}
	if shortest == 0 {
		return 3 * day
	}
	return shortest
}

func maxCalendarAge(expression string) time.Duration {
	switch expression {
	case "", "minutely", "hourly", "daily":
		return 3 * day
	case "weekly":
		return 8 * day
	case "monthly":
		return 32 * day
	case "quarterly":
		return 93 * day
	case "semiannually", "semi-annually":
		return 185 * day
	case "yearly", "annually":
		return 367 * day
	}
	first := strings.Fields(expression)[0]
	if first[0] >= 'a' && first[0] <= 'z' {
		return 8 * day // Some days of the week.
	}
	if fields := strings.Split(first, "-"); len(fields) > 1 && fields[len(fields)-1] != "*" {
		return 32 * day // Some days of the month.
	}
	return 3 * day
}

// label names the job when there is more than one.
func (report JobReport) label(text string, several bool) string {
	if several {
		return fmt.Sprintf("%s (%s)", text, report.Name)
	}
	return text
}

func (report JobReport) rows(several bool) []Row {
	text := locationTexts[report.destination.location]
	detail := strings.NewReplacer("{backend}", report.destination.backend).Replace(text.detail)
	if report.destination.problem != "" {
		detail = report.destination.problem
	}
	if report.destination.hidden {
		text.summary = "Locked"
	}
	return append([]Row{{"repository", report.label("Backup repository", several), text.state, text.summary, detail}},
		report.runRows(several)...)
}

func (report JobReport) runRows(several bool) []Row {
	last := Row{"last-backup", report.label("Last backup", several), "ok", "Succeeded", "The last backup completed at " + report.CompletedAt + "."}
	logs := "journalctl -u hangar-backup@" + report.ID + ".service"
	rows := []Row{}
	switch {
	case report.successful() == backuprule.Unknown:
		last.State, last.Summary = "unavailable", "No run recorded"
		last.Detail = "No run into the present repository has a result yet."
	case report.stopped:
		last.Summary = "Stopped"
		last.Detail = "The last run was stopped at " + report.FinishedAt + ", for example by a lock of the NAS. The last complete backup is from " + report.CompletedAt + "."
	case report.Result == "partial":
		last.State, last.Summary = "attention", "Incomplete"
		last.Detail = "Some files could not be read at " + report.FinishedAt + ". See " + logs + "."
	case report.Result == "hook-failed":
		last.State, last.Summary = "attention", "Incomplete"
		last.Detail = "The snapshot of " + report.FinishedAt + " exists, but a part of the data is missing. See " + logs + "."
	case !completeResult(report.Result):
		last.State, last.Summary = "attention", "Failed"
		last.Detail = "The last run failed at " + report.FinishedAt + "." + report.cause + " See Hangar or " + logs + "."
	case report.Result != "ok":
		rows = append(rows, Row{"backup-retention", report.label("Old backups", several), "attention", "Not removed",
			"The backup is complete, but the repository keeps more than it should. See Hangar or " + logs + "."})
	}
	return append([]Row{last, report.ageRow(several)}, rows...)
}

func (report JobReport) ageRow(several bool) Row {
	id, label := "backup-age", report.label("Recent backup", several)
	days := int(report.maxAge / day)
	switch report.current() {
	case backuprule.Yes:
		return Row{id, label, "ok", "Yes", fmt.Sprintf("The last complete backup is not older than the %d days that its schedule allows.", days)}
	case backuprule.No:
		return Row{id, label, "attention", "No", fmt.Sprintf("The last run failed, or the last complete backup is older than %d days. "+
			"Check that hangar-backup@%s.timer is active, then run the job in Hangar. The timer runs only while the NAS is unlocked.", days, report.ID)}
	case backuprule.Unknown:
	}
	return Row{id, label, "unavailable", "Unknown", "No complete backup into the present repository is known."}
}

// otherRow reports a job that an administrator added for other data.
func (report JobReport) otherRow() Row {
	row := report.runRows(false)[0]
	row.ID, row.Label = "other-backup", "Backup job "+report.Name
	switch {
	case report.destination.location == backuprule.Invalid:
		row.State, row.Summary, row.Detail = "attention", "Invalid", report.destination.problem
	case row.State == "ok" && report.current() == backuprule.No:
		row.State, row.Summary = "attention", "Out of date"
	}
	return row
}
