package backupstatus

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
)

var mountinfoFixture = strings.Join([]string{
	"22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda2 rw",
	"40 22 0:40 / /tank rw shared:20 - zfs tank/nas rw,xattr",
	"41 22 0:41 / /srv/apps rw shared:21 - zfs tank/apps rw,xattr",
	`42 22 0:42 / /mnt/usb\040disk rw shared:22 - ext4 /dev/sdb1 rw`,
	"43 22 0:43 / /backup rw shared:23 - zfs vault/restic rw,xattr",
	"44 22 0:44 / /tankfoo rw shared:24 - xfs /dev/sdc1 rw",
	"45 22 0:45 / /run rw shared:25 - tmpfs tmpfs rw",
	"46 22 0:46 / /dev/shm rw shared:26 - tmpfs tmpfs rw",
	"47 22 0:47 / /proc rw shared:27 - proc proc rw",
	"malformed row without separator",
}, "\n")

const secretRepository = "rest:https://backup-user:hunter2-secret@backup.example.test/nas"

func identity(value string) string { return value }

func classify(reference string, mountinfo *string, resolve func(string) string) string {
	if resolve == nil {
		resolve = identity
	}
	var mounts []Mount
	if mountinfo != nil {
		mounts = ParseMountinfo(*mountinfo)
	}
	return locationNames[Classify(reference, "tank", "/tank", mounts, resolve).Location]
}

func ptr(value string) *string { return &value }

func TestNetworkBackendsAreOffPoolAndNamedOnlyByBackend(t *testing.T) {
	for reference, backend := range map[string]string{
		"rclone:gdrive:nas-backup":       "rclone",
		"s3:s3.amazonaws.com/bucket/nas": "s3",
		"b2:bucket:nas":                  "b2",
		"sftp:backup@host:/srv/restic":   "sftp",
		secretRepository:                 "rest",
		"azure:container:/nas":           "azure",
		"gs:bucket:/nas":                 "gs",
		"swift:container:/nas":           "swift",
	} {
		got := Classify(reference, "tank", "/tank", nil, identity)
		if got.Backend != backend || got.Location != backuprule.Network {
			t.Errorf("%q = %v", reference, got)
		}
	}
}

func TestPathsOnTheManagedPoolAreSamePool(t *testing.T) {
	for _, reference := range []string{"/tank/backups/restic-system", "local:/tank/backups/restic-system", "/tank", "/tank/../tank/backups", "/srv/apps/restic"} {
		if got := classify(reference, ptr(mountinfoFixture), nil); got != "same-pool" {
			t.Errorf("%q = %s", reference, got)
		}
	}
	if got := classify("/tank/backups", nil, nil); got != "same-pool" {
		t.Errorf("lexical containment without mountinfo = %s", got)
	}
}

func TestSymlinkIntoThePoolIsSamePool(t *testing.T) {
	got := classify("/var/backups/restic", ptr(mountinfoFixture), func(string) string { return "/tank/backups/restic" })
	if got != "same-pool" {
		t.Fatal(got)
	}
}

func TestOtherFilesystemsAndOtherPoolsAreOffPool(t *testing.T) {
	for _, reference := range []string{"/mnt/usb disk/restic", "/backup/restic", "/tankfoo/restic"} {
		if got := classify(reference, ptr(mountinfoFixture), nil); got != "off-pool" {
			t.Errorf("%q = %s", reference, got)
		}
	}
	for _, reference := range []string{"/var/lib/restic", "/mnt/usb/restic"} {
		if got := classify(reference, ptr(mountinfoFixture), nil); got != "system-disk" {
			t.Errorf("%q = %s", reference, got)
		}
	}
}

func TestUnknownMountIsUnverifiedAndMalformedRepositoriesAreInvalid(t *testing.T) {
	if got := classify("/mnt/usb/restic", nil, nil); got != "unverified" {
		t.Error(got)
	}
	if got := classify("/mnt/usb/restic", ptr("garbage"), nil); got != "unverified" {
		t.Error(got)
	}
	for _, reference := range []string{"backups/restic", "local:relative", "ftp:host/path", `C:\restic`} {
		if got := classify(reference, ptr(mountinfoFixture), nil); got != "invalid" {
			t.Errorf("%q = %s", reference, got)
		}
	}
}

func TestBackendWithoutADestinationIsInvalid(t *testing.T) {
	for _, reference := range []string{"rclone:", "s3:", "rest:/", "sftp: ", "b2:::"} {
		if got := classify(reference, ptr(mountinfoFixture), nil); got != "invalid" {
			t.Errorf("%q = %s", reference, got)
		}
	}
}

func TestMemoryBackedAndPseudoFilesystemsAreVolatile(t *testing.T) {
	for _, reference := range []string{"/run/restic", "local:/dev/shm/restic", "/proc/restic"} {
		if got := classify(reference, ptr(mountinfoFixture), nil); got != "volatile" {
			t.Errorf("%q = %s", reference, got)
		}
	}
}

func TestRealpathResolvesSymlinksAndKeepsMissingTails(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop", filepath.Join(root, "loop")); err != nil {
		t.Fatal(err)
	}
	if got := realpath(root + "/link/missing/../x"); got != root+"/real/x" {
		t.Errorf("link = %s", got)
	}
	if got := realpath(root + "/loop/tail"); !strings.HasSuffix(got, "/loop/tail") {
		t.Errorf("loop = %s", got)
	}
}

// fixture mirrors the Python PolicyFixture.
type fixture struct {
	t          *testing.T
	root       string
	mountinfo  string
	policyPath string
	policy     map[string]any
}

func newFixture(t *testing.T, root string, overrides map[string]any) *fixture {
	t.Helper()
	if root == "" {
		root = t.TempDir()
	}
	f := &fixture{t: t, root: root, mountinfo: filepath.Join(root, "mountinfo"), policyPath: filepath.Join(root, "backup-policy.json")}
	t.Setenv("NAS_STORAGE_POOL", "tank")
	f.write(f.mountinfo, mountinfoFixture)
	f.policy = map[string]any{
		"schemaVersion": 1, "enabled": true,
		"hangarConfiguration": filepath.Join(root, "hangar"), "hangarState": filepath.Join(root, "state"),
		"rcloneConfiguration": filepath.Join(root, "rclone.conf"), "sourceTree": filepath.Join(root, "tree"),
		"replicationTarget": "", "restoreVerification": true,
		"storageRoot": "/tank", "recordDirectory": filepath.Join(root, "records"),
		"runtimeState": filepath.Join(root, "runtime-state.json"),
	}
	for key, value := range overrides {
		f.policy[key] = value
	}
	f.savePolicy()
	return f
}

func (f *fixture) write(path, content string) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) savePolicy() {
	f.t.Helper()
	raw, err := json.Marshal(f.policy)
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(f.policyPath, string(raw))
}

// place writes a file of Hangar.
func (f *fixture) place(name string, value any) {
	f.t.Helper()
	path := filepath.Join(f.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		f.t.Fatal(err)
	}
	f.write(path, mustMarshal(value))
}

func (f *fixture) job(id, repository, source string) {
	f.place("hangar/jobs/"+id+".json", map[string]any{"id": id, "name": strings.ToUpper(id), "repo": repository, "enabled": true,
		"sources":  []any{map[string]any{"id": "main", "kind": "filesystem", "paths": []string{source}}},
		"schedule": map[string]any{"calendar": "daily"}})
}

func definition(reference string) map[string]any {
	kind, rest, _ := strings.Cut(reference, ":")
	name, prefix, _ := strings.Cut(rest, ":")
	switch kind {
	case "rclone":
		return map[string]any{"kind": kind, "remote": name, "prefix": prefix}
	case "b2":
		return map[string]any{"kind": kind, "bucket": name, "prefix": prefix}
	case "rest":
		return map[string]any{"kind": kind, "url": rest}
	case "s3":
		endpoint, bucket, _ := strings.Cut(rest, "/")
		return map[string]any{"kind": kind, "endpoint": endpoint, "bucket": bucket}
	}
	return map[string]any{"kind": "local", "path": reference}
}

// setRepository gives the job of the appliance a repository.
func (f *fixture) setRepository(reference string) {
	f.job("nas", "main", filepath.Join(f.root, "tree"))
	f.place("hangar/repos/main.json", definition(reference))
	f.write(filepath.Join(f.root, "hangar/repos/main.key"), "secret")
}

// ran writes the record of hangar-run for a run into the present repository.
func (f *fixture) ran(status, kind string, finished time.Time) {
	identity := f.loaded().destination("main", nil).identity
	record := map[string]any{"job": "nas", "status": status, "kind": kind, "repository": identity, "finished": float64(finished.Unix())}
	if completeResult(status) {
		record["last_complete"] = map[string]any{"finished": record["finished"], "repository": identity, "snapshot": "1"}
	} else {
		var previous map[string]any
		if raw, err := os.ReadFile(filepath.Join(f.root, "state/nas.json")); err == nil && json.Unmarshal(raw, &previous) == nil {
			record["last_complete"] = previous["last_complete"]
		}
	}
	f.place("state/nas.json", record)
}

func (f *fixture) loaded() *Policy {
	f.t.Helper()
	policy, err := LoadPolicy(f.policyPath)
	if err != nil {
		f.t.Fatal(err)
	}
	return policy
}

func (f *fixture) run(env map[string]string, argv ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	environ := []string{}
	for key, value := range env {
		environ = append(environ, key+"="+value)
	}
	code := Run(append([]string{"--policy", f.policyPath, "--mountinfo", f.mountinfo}, argv...), environ, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func (f *fixture) status() map[string]any {
	f.t.Helper()
	code, out, errText := f.run(nil, "status")
	if code != 0 {
		f.t.Fatalf("status exit %d: %s", code, errText)
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(out), &value); err != nil {
		f.t.Fatal(err)
	}
	return value
}

func (f *fixture) mustRun(env map[string]string, argv ...string) {
	f.t.Helper()
	if code, _, errText := f.run(env, argv...); code != 0 {
		f.t.Fatalf("%v exit %d: %s", argv, code, errText)
	}
}

func rowsOf(value map[string]any) map[string]map[string]any {
	rows := map[string]map[string]any{}
	for _, raw := range value["rows"].([]any) {
		row := raw.(map[string]any)
		rows[row["id"].(string)] = row
	}
	return rows
}

func success() map[string]string { return map[string]string{"SERVICE_RESULT": "success"} }

func utc(year int, month time.Month, day, hour, minute, second, nanos int) time.Time {
	return time.Date(year, month, day, hour, minute, second, nanos, time.UTC)
}

func TestResultIsBoundToTheRepositoryCapturedWhenTheRunStarted(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("rclone:old:nas-backup")
	f.mustRun(nil, "start", "restore-verify")
	attempt := filepath.Join(f.root, "records", "restore-verify.attempt.json")
	if info, err := os.Stat(attempt); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("attempt mode: %v %v", info, err)
	}
	f.setRepository("rclone:new:nas-backup")
	f.mustRun(success(), "record", "restore-verify")
	if _, err := os.Stat(attempt); !os.IsNotExist(err) {
		t.Fatal("attempt should be removed")
	}
	value := f.status()
	if value["lastRestoreVerification"] != nil || rowsOf(value)["restore-verification"]["summary"] != "No run recorded" {
		t.Fatalf("old success relabelled the new repository: %v", value)
	}
}

func mustAttempt(t *testing.T, policy *Policy, name string, now time.Time) *Attempt {
	t.Helper()
	attempt, err := WriteAttempt(policy, name, now)
	if err != nil {
		t.Fatal(err)
	}
	return attempt
}

func mustRecord(t *testing.T, policy *Policy, name string, env map[string]string, now time.Time) *Record {
	t.Helper()
	record, err := WriteRecord(policy, name, env, now)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestRetryWithoutResultCannotReuseSuccessWhenClocksOverlap(t *testing.T) {
	firstStart := utc(2026, 11, 9, 3, 0, 0, 100_000_000)
	firstFinish := utc(2026, 11, 9, 3, 0, 0, 200_000_000)
	for _, name := range RecordNames {
		rowID := map[string]string{"restore-verify": "restore-verification", "replication": "replication"}[name]
		for _, retryStart := range []time.Time{utc(2026, 11, 9, 3, 0, 0, 900_000_000), utc(2026, 11, 8, 3, 0, 0, 100_000_000)} {
			t.Run(fmt.Sprintf("%s/%s", name, retryStart.Format(time.RFC3339Nano)), func(t *testing.T) {
				f := newFixture(t, "", map[string]any{"replicationTarget": "backup@other:pool/nas"})
				f.setRepository("b2:bucket:nas")
				policy := f.loaded()
				first := mustAttempt(t, policy, name, firstStart)
				mustRecord(t, policy, name, success(), firstFinish)
				retry := mustAttempt(t, policy, name, retryStart)
				value := f.status()
				if rowsOf(value)[rowID]["summary"] != "Not recorded" {
					t.Fatalf("status: %v", value)
				}
				if first.RunID == "" || first.RunID == retry.RunID {
					t.Fatal("run IDs must be unique")
				}
				record := mustRecord(t, policy, name, map[string]string{"SERVICE_RESULT": "exit-code"}, retryStart)
				if record.RunID != retry.RunID || rowsOf(f.status())[rowID]["summary"] != "Failed" {
					t.Fatalf("record: %v", record)
				}
			})
		}
	}
}

func TestCompletedAttemptSurvivesResultWriteBeforeUnlinkWithBackwardClock(t *testing.T) {
	for _, name := range RecordNames {
		rowID := map[string]string{"restore-verify": "restore-verification", "replication": "replication"}[name]
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "", map[string]any{"replicationTarget": "backup@other:pool/nas"})
			f.setRepository("b2:bucket:nas")
			policy := f.loaded()
			start := utc(2026, 11, 9, 3, 0, 0, 0)
			attempt := mustAttempt(t, policy, name, start)
			attemptPath := filepath.Join(f.root, "records", name+".attempt.json")
			original := removeFile
			removeFile = func(path string) error {
				if path == attemptPath {
					return errors.New("injected interruption before attempt removal")
				}
				return original(path)
			}
			defer func() { removeFile = original }()
			if _, err := WriteRecord(policy, name, success(), utc(2026, 11, 8, 3, 0, 0, 0)); err == nil || !strings.Contains(err.Error(), "injected interruption") {
				t.Fatalf("err = %v", err)
			}
			if _, err := os.Stat(attemptPath); err != nil {
				t.Fatal("attempt should remain")
			}
			record, _ := ReadRecord(policy, name)
			if record == nil || record.RunID != attempt.RunID {
				t.Fatalf("record not persisted: %v", record)
			}
			value := f.status()
			if rowsOf(value)[rowID]["summary"] != "Succeeded" {
				t.Fatalf("status: %v", value)
			}
		})
	}
}

func TestStoppedRunKeepsTheLastRecord(t *testing.T) {
	f := newFixture(t, "", nil)
	policy := f.loaded()
	first := mustAttempt(t, policy, "restore-verify", time.Time{})
	mustRecord(t, policy, "restore-verify", success(), time.Time{})
	mustAttempt(t, policy, "restore-verify", time.Time{})
	stopped := map[string]string{"SERVICE_RESULT": "success", "EXIT_STATUS": "130"}
	if record := mustRecord(t, policy, "restore-verify", stopped, time.Time{}); record != nil {
		t.Fatalf("record = %v", record)
	}
	if _, err := os.Lstat(filepath.Join(f.root, "records", "restore-verify.attempt.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the attempt is still there: %v", err)
	}
	if record, _ := ReadRecord(policy, "restore-verify"); record == nil || record.RunID != first.RunID {
		t.Fatalf("record = %v", record)
	}
}

func TestStatusReportsTheSameResultItCorrelatesWithTheAttempt(t *testing.T) {
	for _, name := range RecordNames {
		rowID, key := "restore-verification", "lastRestoreVerification"
		if name == "replication" {
			rowID, key = "replication", "lastReplication"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "", map[string]any{"replicationTarget": "backup@other:pool/nas"})
			f.setRepository("b2:bucket:nas")
			policy := f.loaded()
			mustAttempt(t, policy, name, time.Time{})
			previous := mustRecord(t, policy, name, success(), time.Time{})
			original := readAttemptFunc
			defer func() { readAttemptFunc = original }()
			readAttemptFunc = func(runs Runs) *Attempt {
				if runs.Name == name {
					attempt := mustAttempt(t, policy, name, time.Time{})
					merged := *previous
					merged.RunID, merged.StartedAt, merged.Repository = attempt.RunID, &attempt.StartedAt, attempt.Repository
					merged.Result = "exit-code"
					if err := writePrivateJSON(filepath.Join(f.root, "records", name+".json"), merged); err != nil {
						t.Fatal(err)
					}
				}
				return original(runs)
			}
			value := f.status()
			if rowsOf(value)[rowID]["summary"] != "Failed" || value[key].(map[string]any)["result"] != "exit-code" {
				t.Fatalf("status: %v", value)
			}
		})
	}
}

func TestMatchingRunIDAlsoRequiresMatchingRepositoryFingerprint(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("b2:bucket:old")
	policy := f.loaded()
	attempt := mustAttempt(t, policy, "restore-verify", time.Time{})
	f.setRepository("b2:bucket:new")
	record := mustRecord(t, policy, "restore-verify", success(), time.Time{})
	if record.Repository == nil || attempt.Repository == nil || *record.Repository != *attempt.Repository {
		t.Fatal("record must carry the fingerprint captured at start")
	}
	if f.status()["lastRestoreVerification"] != nil {
		t.Fatal("old repository result must not be reported")
	}
	current, _ := destinationFingerprint(policy, "restore-verify")
	attempt.Repository = &current
	if err := writePrivateJSON(filepath.Join(f.root, "records", "restore-verify.attempt.json"), attempt); err != nil {
		t.Fatal(err)
	}
	value := f.status()
	if rowsOf(value)["restore-verification"]["summary"] != "Not recorded" {
		t.Fatalf("status: %v", value)
	}
}

func TestLegacyResultsAreUsableButCannotAcknowledgeOutstandingAttempts(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("b2:bucket:nas")
	policy := f.loaded()
	fingerprint, _ := destinationFingerprint(policy, "restore-verify")
	aID := strings.Repeat("a", 32)
	for _, ids := range [][2]any{{nil, nil}, {nil, aID}, {aID, nil}, {"", ""}} {
		attempt := map[string]any{"startedAt": "2026-11-09T03:00:00+00:00", "repository": fingerprint}
		record := map[string]any{"startedAt": attempt["startedAt"], "repository": fingerprint, "finishedAt": "2026-11-09T03:00:00+00:00", "result": "success"}
		if ids[0] != nil {
			attempt["runId"] = ids[0]
		}
		if ids[1] != nil {
			record["runId"] = ids[1]
		}
		attemptPath := filepath.Join(f.root, "records", "restore-verify.attempt.json")
		if err := writePrivateJSON(filepath.Join(f.root, "records", "restore-verify.json"), record); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(attemptPath)
		if f.status()["lastRestoreVerification"] == nil {
			t.Fatalf("%v: legacy result should be usable", ids)
		}
		if err := writePrivateJSON(attemptPath, attempt); err != nil {
			t.Fatal(err)
		}
		value := f.status()
		if rowsOf(value)["restore-verification"]["summary"] != "Not recorded" {
			t.Fatalf("%v: %v", ids, value)
		}
	}
}

func TestRestoreVerificationOlderThanTheLastBackupSaysSo(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("s3:host/bucket")
	policy := f.loaded()
	early, late := utc(2026, 11, 1, 3, 0, 0, 0), utc(2026, 11, 9, 3, 0, 0, 0)
	mustRecord(t, policy, "restore-verify", success(), early)
	f.ran("ok", "OK", late)
	detail := rowsOf(f.status())["restore-verification"]["detail"].(string)
	if !strings.Contains(detail, "latest when verification started") || !strings.Contains(detail, "later backups have not been restore-verified") {
		t.Fatal(detail)
	}
	mustRecord(t, policy, "restore-verify", success(), late)
	f.ran("ok", "OK", early)
	if detail = rowsOf(f.status())["restore-verification"]["detail"].(string); strings.Contains(detail, "later backups") {
		t.Fatal(detail)
	}
}

func TestInvalidUTF8PolicyMountinfoAndRecordsDoNotCrash(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("b2:bucket:nas")
	records := filepath.Join(f.root, "records")
	if err := os.Mkdir(records, 0o700); err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join(records, "restore-verify.json"), "\xff\xfe")
	f.write(f.mountinfo, "\xff")
	if f.status()["lastRestoreVerification"] != nil {
		t.Fatal("garbage record must be ignored")
	}
	f.write(f.policyPath, "\xff\xfe")
	code, out, errText := f.run(nil, "status")
	if code != 2 || out != "" || !strings.Contains(errText, "unavailable") {
		t.Fatalf("%d %q %q", code, out, errText)
	}
	t.Setenv(PolicyEnv, f.policyPath)
	if StatusFromEnvironment().OK {
		t.Fatal("overview must report unavailable")
	}
}

func TestReplicationSuppliesTheIndependentCopyForASamePoolRepository(t *testing.T) {
	f := newFixture(t, "", map[string]any{"replicationTarget": "backup@other:pool/nas"})
	f.setRepository("/tank/backups/restic")
	f.ran("ok", "OK", now())
	value := f.status()
	rows := rowsOf(value)
	if value["independentCopyConfigured"] != true || value["ok"] != false || rows["replication"]["summary"] != "No run recorded" || rows["repository"]["summary"] != "Same pool" {
		t.Fatalf("a replication that never ran is no independent copy: %v", value)
	}
	f.mustRun(success(), "start", "replication")
	f.mustRun(success(), "record", "replication")
	value = f.status()
	if value["ok"] != true || rowsOf(value)["replication"]["state"] != "ok" {
		t.Fatalf("%v", value)
	}
	f.mustRun(map[string]string{"SERVICE_RESULT": "exit-code"}, "record", "replication")
	value = f.status()
	if value["ok"] != false || rowsOf(value)["replication"]["state"] != "attention" {
		t.Fatalf("%v", value)
	}
}

func TestSystemDiskRepositoryIsNotIndependent(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("/var/lib/restic")
	f.ran("ok", "OK", now())
	value := f.status()
	if value["independentCopyConfigured"] != false || value["ok"] != false || rowsOf(value)["repository"]["summary"] != "System disk" {
		t.Fatalf("%v", value)
	}
}

func TestDisabledRestoreVerificationIsVisible(t *testing.T) {
	f := newFixture(t, "", map[string]any{"restoreVerification": false})
	f.setRepository("b2:bucket:nas")
	if rowsOf(f.status())["restore-verification"]["summary"] != "Disabled" {
		t.Fatal("expected Disabled")
	}
}

func TestStatusNeverPrintsTheRepositoryString(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository(secretRepository)
	code, out, errText := f.run(nil, "status")
	if code != 0 || strings.Contains(out+errText, "hunter2") || strings.Contains(out+errText, "backup.example.test") {
		t.Fatalf("%d %s %s", code, out, errText)
	}
	var value map[string]any
	_ = json.Unmarshal([]byte(out), &value)
	if value["jobs"].([]any)[0].(map[string]any)["repository"].(map[string]any)["backend"] != "rest" {
		t.Fatal(value["jobs"])
	}
}

func TestPolicyErrorsFailClosed(t *testing.T) {
	f := newFixture(t, "", nil)
	with := func(key string, value any) string {
		policy := map[string]any{}
		for k, v := range f.policy {
			policy[k] = v
		}
		if value == missing {
			delete(policy, key)
		} else {
			policy[key] = value
		}
		raw, _ := json.Marshal(policy)
		return string(raw)
	}
	cases := map[string]string{
		"broken":              "{broken",
		"trailing":            `{"schemaVersion": 1} x`,
		"array":               "[]",
		"wrong schema":        `{"schemaVersion": 2}`,
		"string flag":         with("enabled", "yes"),
		"relative root":       with("storageRoot", "tank"),
		"relative record dir": with("recordDirectory", "records"),
		"relative hangar":     with("hangarConfiguration", "x"),
		"missing tree":        with("sourceTree", missing),
		"unknown field":       with("extra", true),
		"missing flag":        with("replicationTarget", missing),
		"unclean root":        with("storageRoot", "/tank/../srv"),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			f.write(f.policyPath, content)
			code, out, errText := f.run(nil, "status")
			if code != 2 || out != "" || !strings.Contains(errText, "nas-backup-status:") {
				t.Fatalf("%d %q %q", code, out, errText)
			}
			if code, _, _ := f.run(nil, "jobs"); code != 2 {
				t.Fatalf("jobs exit %d", code)
			}
		})
	}
}

type missingValue struct{}

var missing any = missingValue{}

func TestSchemaVersionIsExactlyTheInteger1(t *testing.T) {
	for _, version := range []string{"1.0", "true", `"1"`, "2"} {
		f := newFixture(t, "", nil)
		f.write(f.policyPath, strings.Replace(mustMarshal(f.policy), `"schemaVersion":1`, `"schemaVersion":`+version, 1))
		if _, err := LoadPolicy(f.policyPath); err == nil {
			t.Errorf("%s accepted", version)
		}
	}
}

func mustMarshal(value any) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

func TestOverviewStatusReportsAMissingPolicyExplicitly(t *testing.T) {
	t.Setenv(PolicyEnv, filepath.Join(t.TempDir(), "absent.json"))
	value := StatusFromEnvironment()
	if value.OK || !strings.Contains(value.Error, "unavailable") || value.Rows == nil || len(value.Rows) != 0 {
		t.Fatalf("%v", value)
	}
	if raw := mustMarshal(value); !strings.Contains(raw, `"rows":[]`) {
		t.Fatal(raw)
	}
}

func TestStatusFromEnvironmentUsesMountinfoEnvironment(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("/mnt/usb disk/restic")
	t.Setenv(PolicyEnv, f.policyPath)
	t.Setenv(MountinfoEnv, f.mountinfo)
	if got := StatusFromEnvironment().Jobs[0].Repository.Location; got != "off-pool" {
		t.Fatal(got)
	}
}

func TestRecordRequiresSystemdResultAndWritesAReadableRecord(t *testing.T) {
	f := newFixture(t, "", nil)
	code, _, errText := f.run(nil, "record", "restore-verify")
	if code != 2 || !strings.Contains(errText, "ExecStopPost") {
		t.Fatalf("%d %q", code, errText)
	}
	path := filepath.Join(f.root, "records", "restore-verify.json")
	if _, err := os.Stat(path); err == nil {
		t.Fatal("record written without SERVICE_RESULT")
	}
	for _, bad := range []string{"Success", "1", "a_b", strings.Repeat("a", 65), "success\n"} {
		if _, err := WriteRecord(f.loaded(), "restore-verify", map[string]string{"SERVICE_RESULT": bad}, time.Time{}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}

	record := mustRecord(t, f.loaded(), "restore-verify", map[string]string{"SERVICE_RESULT": "timeout", "EXIT_CODE": strings.Repeat("é", 70)}, utc(2026, 11, 9, 3, 0, 0, 0))
	raw, _ := os.ReadFile(path)
	var onDisk map[string]any
	if err := json.Unmarshal(raw, &onDisk); err != nil || onDisk["finishedAt"] != "2026-11-09T03:00:00Z" || record.FinishedAt != onDisk["finishedAt"] || onDisk["runId"] != record.RunID {
		t.Fatalf("%v %v", onDisk, err)
	}
	if len([]rune(onDisk["exitCode"].(string))) != 64 {
		t.Fatalf("exitCode not truncated to 64 characters: %v", onDisk["exitCode"])
	}
	info, _ := os.Stat(path)
	dir, _ := os.Stat(filepath.Dir(path))
	if info.Mode().Perm() != 0o600 || dir.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", info.Mode().Perm(), dir.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			t.Errorf("temporary file left behind: %s", entry.Name())
		}
	}
	if _, err := WriteRecord(f.loaded(), "../escape", success(), time.Time{}); err == nil {
		t.Fatal("unknown record name accepted")
	}
	if code, _, _ := f.run(nil, "record", "other"); code != 2 {
		t.Fatalf("record other exit %d", code)
	}
}

func TestCorruptRecordIsTreatedAsNoRun(t *testing.T) {
	f := newFixture(t, "", nil)
	records := filepath.Join(f.root, "records")
	if err := os.Mkdir(records, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"{broken", "[]", `{"result": "success"}`, `{"finishedAt": "x"}`, `{"result": 1, "finishedAt": "x"}`} {
		f.write(filepath.Join(records, "restore-verify.json"), content)
		if record, _ := ReadRecord(f.loaded(), "restore-verify"); record != nil {
			t.Errorf("%q accepted", content)
		}
	}
	if _, err := ReadRecord(f.loaded(), "nope"); err == nil {
		t.Error("unknown name accepted")
	}
}

func TestCommandLineParsing(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("b2:bucket:nas")
	for name, argv := range map[string][]string{
		"no command":       {},
		"unknown command":  {"frobnicate"},
		"unknown option":   {"--bogus", "status"},
		"missing value":    {"--policy"},
		"start no name":    {"start"},
		"start bad name":   {"start", "other"},
		"extra argument":   {"status", "extra"},
		"extra after name": {"start", "replication", "extra"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := Run(argv, nil, &stdout, &stderr); code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "error:") {
				t.Fatalf("%d %q %q", code, stdout.String(), stderr.String())
			}
		})
	}
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"--policy=" + f.policyPath, "--mountinfo", f.mountinfo, "status"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("equals and separate options: %d %s", code, stderr.String())
	}
	// Abbreviated options are not options.
	if code := Run([]string{"--pol=" + f.policyPath, "status"}, nil, &stdout, &stderr); code != 2 {
		t.Fatalf("abbreviated option exit %d", code)
	}
	if code := Run([]string{"-h"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("help exit %d", code)
	}
}

func TestEnvironmentSelectsPolicyAndMountinfo(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("/mnt/usb disk/restic")
	var stdout, stderr bytes.Buffer
	code := Run([]string{"status"}, []string{PolicyEnv + "=" + f.policyPath, MountinfoEnv + "=" + f.mountinfo}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), `"location": "off-pool"`) {
		t.Fatalf("%d %s %s", code, stdout.String(), stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "{\n  \"ok\": ") || !strings.HasSuffix(stdout.String(), "}\n") {
		t.Fatalf("output is not indented JSON: %q", stdout.String())
	}
}

func TestParseMountinfoUnescapesFieldsAndSkipsMalformedRows(t *testing.T) {
	mounts := ParseMountinfo(mountinfoFixture)
	if len(mounts) != 9 {
		t.Fatalf("%d mounts", len(mounts))
	}
	if mounts[3] != (Mount{Root: "/", Point: "/mnt/usb disk", Filesystem: "ext4", Source: "/dev/sdb1"}) {
		t.Fatalf("%v", mounts[3])
	}
}

func TestBackendsServedByThisHostAreNotIndependent(t *testing.T) {
	hostname, _ := os.Hostname()
	for _, reference := range []string{
		"rest:http://127.0.0.1:8000/", "rest:https://user:pw@localhost/nas", "rest:http://[::1]:8000/nas", "rest:http://0.0.0.0/",
		"rest:http://127.1.2.3/", "rest:http://LOCALHOST./", "rest:http://backup.localhost:8000/",
		"sftp:localhost:", "sftp:backup@127.0.0.1:/srv/restic", "sftp://backup@localhost//srv/restic", "sftp:[::1]:/srv",
		"s3:http://localhost:9000/bucket", "s3:127.0.0.1:9000/bucket",
		"rclone:local:/mnt/backup", "rclone::local:/mnt/backup", "rclone:/mnt/backup", "rclone:./relative",
		"sftp:" + hostname + ":/srv", "sftp:" + strings.ToUpper(hostname) + ":/srv",
	} {
		if hostname == "" && strings.Contains(reference, "sftp::") {
			continue
		}
		if got := Classify(reference, "tank", "/tank", nil, identity); got.Location != backuprule.ThisHost {
			t.Errorf("%q = %v", reference, got)
		}
	}
	for _, reference := range []string{
		"rest:https://backup.example.test/nas", "sftp:backup@host.example.test:/srv", "sftp://u@203.0.113.9//srv",
		"rest:http://[2001:db8::1]:8000/", "s3:s3.amazonaws.com/bucket", "rclone:localdisk:nas", "rclone:gdrive:local:x",
		"rest:https://localhost.example.test/", "b2:bucket:nas",
	} {
		if got := Classify(reference, "tank", "/tank", nil, identity); got.Location != backuprule.Network {
			t.Errorf("%q = %v", reference, got)
		}
	}
	if got := classifyNames(t, "rest:http://127.0.0.1:8000/"); got != "this-host" {
		t.Errorf("%s", got)
	}
}

func classifyNames(t *testing.T, reference string) string {
	t.Helper()
	return locationNames[Classify(reference, "tank", "/tank", nil, identity).Location]
}

func TestThisHostMatchesLocalInterfaceAddresses(t *testing.T) {
	addresses, err := net.InterfaceAddrs()
	if err != nil || len(addresses) == 0 {
		t.Skip("no interface addresses")
	}
	prefix, err := netip.ParsePrefix(addresses[0].String())
	if err != nil {
		t.Skip("unparseable interface address")
	}
	if got := Classify("rest:http://"+prefix.Addr().String()+":8000/", "tank", "/tank", nil, identity); got.Location != backuprule.ThisHost {
		t.Errorf("%v", got)
	}
}

func TestThisHostStatusTextIsNotOffPool(t *testing.T) {
	if backuprule.Independent(backuprule.ThisHost) {
		t.Fatal("a backend on this host is not an independent copy")
	}
	if text := locationTexts[backuprule.ThisHost]; text.state != "attention" || !strings.Contains(text.detail, "this machine") {
		t.Fatalf("%+v", text)
	}
}

func TestMain(m *testing.M) {
	// The recorded runs in these tests end on this day.
	now = func() time.Time { return time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC) }
	secretsShown = func(string) bool { return true }
	os.Exit(m.Run())
}

func (f *fixture) evidence(want map[string]string) map[string]map[string]any {
	f.t.Helper()
	value := f.status()
	got := value["evidence"].(map[string]any)
	if got["replacementHostVerified"] != "unknown" {
		f.t.Errorf("no observation of this host proves a replacement host: %v", got)
	}
	for key, answer := range want {
		if got[key] != answer {
			f.t.Errorf("%s = %v, want %s", key, got[key], answer)
		}
	}
	return rowsOf(value)
}

func TestAFailedRecordingIsNeverReadAsSuccess(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("b2:bucket:nas")
	policy := f.loaded()
	mustRecord(t, policy, "restore-verify", success(), utc(2026, 11, 8, 3, 0, 0, 0))
	mustAttempt(t, policy, "restore-verify", utc(2026, 11, 9, 3, 0, 0, 0))
	// ExecStopPost could not write its result.
	records := filepath.Join(f.root, "records")
	if err := os.Rename(records, records+".away"); err != nil {
		t.Fatal(err)
	}
	f.write(records, "not a directory")
	if code, _, _ := f.run(success(), "record", "restore-verify"); code == 0 {
		t.Fatal("the failed recording was not reported")
	}
	if err := errors.Join(os.Remove(records), os.Rename(records+".away", records)); err != nil {
		t.Fatal(err)
	}
	f.evidence(map[string]string{"restoreVerified": "unknown"})
}

func TestBtrfsRepositoryClassification(t *testing.T) {
	t.Setenv("NAS_STORAGE_BACKEND", "btrfs")
	btrfsMounts := strings.Join([]string{
		"22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda2 rw",
		"40 22 0:40 /nas /tank rw shared:20 - btrfs /dev/mapper/nas-tank-1111 rw,subvol=/nas",
		"41 22 0:40 /other /srv/same-pool rw shared:21 - btrfs /dev/mapper/nas-tank-2222 rw,subvol=/other",
		"42 22 0:41 / /mnt/usb rw shared:22 - btrfs /dev/sdd1 rw",
	}, "\n")
	if got := classify("/tank/backups", ptr(btrfsMounts), nil); got != "same-pool" {
		t.Fatalf("/tank/backups = %s, want same-pool", got)
	}
	if got := classify("/srv/same-pool/restic", ptr(btrfsMounts), nil); got != "same-pool" {
		t.Fatalf("/srv/same-pool/restic = %s, want same-pool", got)
	}
	if got := classify("/mnt/usb/restic", ptr(btrfsMounts), nil); got != "off-pool" {
		t.Fatalf("/mnt/usb/restic = %s, want off-pool", got)
	}
}
