package backupstatus

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func TestAJobWithoutARepositoryNeedsAttention(t *testing.T) {
	f := newFixture(t, "", nil)
	if row := rowsOf(f.status())["repository"]; row["summary"] != "Not configured" || row["state"] != "attention" {
		t.Errorf("no job: %v", row)
	}
	f.job("nas", "", filepath.Join(f.root, "tree"))
	if row := rowsOf(f.status())["repository"]; row["state"] != "attention" || !strings.Contains(row["detail"].(string), "no repository") {
		t.Errorf("no repository: %v", row)
	}
	f.job("nas", "main", filepath.Join(f.root, "tree"))
	if row := rowsOf(f.status())["repository"]; row["state"] != "attention" || !strings.Contains(row["detail"].(string), "does not exist") {
		t.Errorf("missing repository: %v", row)
	}
	f.place("hangar/repos/main.json", definition("b2:bucket:nas"))
	if row := rowsOf(f.status())["repository"]; row["state"] != "attention" || !strings.Contains(row["detail"].(string), "password") {
		t.Errorf("missing password: %v", row)
	}
	f.evidence(map[string]string{"configured": "no", "successful": "unknown", "current": "unknown", "independent": "no"})
	f.setRepository("b2:bucket:nas")
	f.evidence(map[string]string{"configured": "yes", "successful": "unknown", "current": "unknown", "independent": "yes"})

	disabled := newFixture(t, "", map[string]any{"enabled": false, "restoreVerification": false})
	disabled.setRepository("b2:bucket:nas")
	value := disabled.status()
	if rows := rowsOf(value); rows["repository"]["summary"] != "Not configured" || value["ok"] != false || rows["last-backup"] != nil {
		t.Errorf("disabled: %v", value)
	}
}

func TestStatusReportsAnUnreadableRepository(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read the repository regardless of file mode")
	}
	f := newFixture(t, "", nil)
	f.setRepository("b2:bucket:nas")
	if err := os.Chmod(filepath.Join(f.root, "hangar/repos/main.json"), 0); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := f.run(nil, "status")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "permission denied") {
		t.Fatalf("status %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// Every outcome that hangar-run records, with the time of an earlier complete run.
func TestEveryRecordedResultIsReported(t *testing.T) {
	early, late := utc(2026, 11, 9, 1, 0, 0, 0), utc(2026, 11, 9, 3, 0, 0, 0)
	for _, tc := range []struct{ status, kind, summary, state, successful, extra string }{
		{"ok", "OK", "Succeeded", "ok", "yes", ""},
		{"partial", "READ_ERRORS", "Incomplete", "attention", "no", ""},
		{"hook-failed", "OK", "Incomplete", "attention", "no", ""},
		{"failed", "WRONG_PASSWORD", "Failed", "attention", "no", ""},
		{"failed", "HOOK_FAILED", "Failed", "attention", "no", ""},
		{"failed", "CANCELLED", "Stopped", "ok", "yes", ""},
		{"prune-failed", "OK", "Succeeded", "ok", "yes", "backup-retention"},
		{"size-limit-exceeded", "OK", "Succeeded", "ok", "yes", "backup-retention"},
		{"a new state", "OK", "Failed", "attention", "no", ""},
	} {
		f := newFixture(t, "", nil)
		f.setRepository("b2:bucket:nas")
		f.ran("ok", "OK", early)
		f.ran(tc.status, tc.kind, late)
		rows := f.evidence(map[string]string{"successful": tc.successful, "current": tc.successful})
		if row := rows["last-backup"]; row["summary"] != tc.summary || row["state"] != tc.state {
			t.Errorf("%s %s: %v", tc.status, tc.kind, row)
		}
		if cause := failureCauses[tc.kind]; !strings.Contains(rows["last-backup"]["detail"].(string), cause) {
			t.Errorf("%s: %v", tc.kind, rows["last-backup"])
		}
		if tc.extra != "" && rows[tc.extra]["state"] != "attention" {
			t.Errorf("%s: %v", tc.status, rows)
		}
	}
	f := newFixture(t, "", nil)
	f.setRepository("b2:bucket:nas")
	f.ran("failed", "CANCELLED", late)
	if row := f.evidence(map[string]string{"successful": "unknown", "current": "unknown"})["last-backup"]; row["state"] != "unavailable" {
		t.Errorf("only a stopped run: %v", row)
	}
}

func TestARunIntoAnotherRepositoryDoesNotCount(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("rclone:old:nas")
	f.ran("ok", "OK", now())
	f.mustRun(success(), "record", "restore-verify")
	if value := f.status(); value["ok"] != true {
		t.Fatalf("%v", value)
	}
	f.setRepository("rclone:new:nas")
	value := f.status()
	rows := rowsOf(value)
	if value["ok"] != false || rows["last-backup"]["summary"] != "No run recorded" || rows["restore-verification"]["summary"] != "No run recorded" {
		t.Errorf("%v", rows)
	}
}

func TestALockedNASReportsItsRecordsAndNoRepository(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("b2:bucket:nas")
	f.ran("ok", "OK", now())
	f.mustRun(success(), "record", "restore-verify")
	secretsShown = func(string) bool { return false }
	defer func() { secretsShown = func(string) bool { return true } }()
	rows := f.evidence(map[string]string{"configured": "unknown", "successful": "yes", "current": "yes", "independent": "unknown", "restoreVerified": "yes"})
	if rows["repository"]["summary"] != "Locked" || rows["repository"]["state"] != "unavailable" {
		t.Errorf("%v", rows["repository"])
	}
}

func TestWhereTheRepositoryLives(t *testing.T) {
	for _, tc := range []struct{ repository, location, independent string }{
		{"b2:bucket:nas", "network", "yes"},
		{"/mnt/usb disk/restic", "off-pool", "yes"},
		{"rest:http://127.0.0.1:8000/nas", "this-host", "no"},
		{"/var/lib/restic", "system-disk", "no"},
		{"/tank/backups/restic", "same-pool", "no"},
		{"rclone:cloud:nas", "network", "yes"},
		{"rclone:disk:nas", "this-host", "no"},
		{"rclone:loop:nas", "this-host", "no"},
	} {
		f := newFixture(t, "", nil)
		f.write(filepath.Join(f.root, "rclone.conf"), "[cloud]\ntype = drive\n\n[disk]\ntype = local\n\n[loop]\ntype = sftp\nhost = 127.0.0.1\n")
		f.setRepository(tc.repository)
		f.ran("ok", "OK", now())
		rows := f.evidence(map[string]string{"configured": "yes", "successful": "yes", "current": "yes", "independent": tc.independent})
		value := f.status()
		if value["ok"] != (tc.independent == "yes") || rows["independent-copy"]["state"] != map[string]string{"yes": "ok", "no": "attention"}[tc.independent] {
			t.Errorf("%s: %v", tc.repository, rows["independent-copy"])
		}
		if location := value["jobs"].([]any)[0].(map[string]any)["repository"].(map[string]any)["location"]; location != tc.location {
			t.Errorf("%s = %v", tc.repository, location)
		}
	}
}

// packages/hangar/contract.sh asks hangar-run for the same value.
func TestIdentityIsTheOneOfHangar(t *testing.T) {
	f := newFixture(t, "", nil)
	f.place("hangar/repos/cloud.json", map[string]any{"kind": "rest", "url": "https://user:pass@backup.example/nas"})
	if got := f.loaded().destination("cloud", nil).identity; got != "cloud:75a65bd67beea1fab171338002402b777d5bfc491f06873208baf9f1a18bff7c" {
		t.Error(got)
	}
}

func TestAnAtSignInThePathDoesNotMakeTwoRepositoriesOne(t *testing.T) {
	for reference, want := range map[string]string{
		"rest:https://user:p@ss@one.example/nas@home":  "rest:https://one.example/nas@home",
		"rest:https://two.example/nas@home":            "rest:https://two.example/nas@home",
		"rest:https://two.example:8000/nas@home":       "rest:https://two.example:8000/nas@home",
		"rest:https://[fd00::1]:8000/nas@home":         "rest:https://[fd00::1]:8000/nas@home",
		"rest:https://user:pa/ss@one.example:8000/nas": "rest:https://one.example:8000/nas",
		"sftp:user@host:/srv/nas":                      "sftp:user@host:/srv/nas",
	} {
		if got := withoutLogin(reference); got != want {
			t.Errorf("%q = %q, not %q", reference, got, want)
		}
	}
}

func TestSeveralJobsMustAllSucceedAndOneMustBeElsewhere(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("/tank/backups/restic")
	f.ran("ok", "OK", now())
	f.job("cloud", "cloud", filepath.Join(f.root, "tree"))
	f.place("hangar/repos/cloud.json", definition("b2:bucket:nas"))
	f.place("hangar/repos/cloud.key", "secret")
	f.job("photos", "main", "/tank/shares/photos")
	f.evidence(map[string]string{"configured": "yes", "successful": "unknown", "current": "unknown", "independent": "yes"})
	identity := f.loaded().destination("cloud", nil).identity
	complete := map[string]any{"finished": now().Unix(), "repository": identity}
	f.place("state/cloud.json", map[string]any{"status": "ok", "kind": "OK", "finished": now().Unix(), "repository": identity, "last_complete": complete})
	if value := f.status(); value["ok"] != true {
		t.Errorf("%v", value)
	}
	rows := rowsOf(f.status())
	if rows["user-files"]["summary"] != "No second copy" || rows["other-backup"]["state"] != "unavailable" || !strings.Contains(rows["last-backup"]["label"].(string), "NAS") {
		t.Errorf("%v", rows)
	}
	if _, out, _ := f.run(nil, "jobs"); out != "cloud\nnas\n" {
		t.Errorf("jobs = %q", out)
	}
	f.ran("failed", "NO_SPACE", now())
	f.evidence(map[string]string{"successful": "no", "current": "no"})
	f.place("hangar/jobs/broken.json", []string{})
	if row := rowsOf(f.status())["backup-jobs"]; row["state"] != "attention" {
		t.Errorf("%v", row)
	}
}

func TestAgeFollowsTheSchedule(t *testing.T) {
	for expression, days := range map[string]int{
		"daily": 3, "hourly": 3, "": 3, "*-*-* 02:00": 3, "02:00": 3, "weekly": 8, "Mon 03:00": 8, "Mon,Thu *-*-* 03:00": 8,
		"monthly": 32, "*-*-01 04:00": 32, "Sun *-*-1..7 04:00": 8, "quarterly": 93, "yearly": 367, "semi-annually": 185,
	} {
		if got := maxAge(calendars{expression}); got != time.Duration(days)*day {
			t.Errorf("%q = %v", expression, got)
		}
	}
	if maxAge(calendars{"monthly", "daily"}) != 3*day || maxAge(nil) != 3*day {
		t.Error("the most frequent schedule counts")
	}
	for finished, want := range map[time.Time]string{
		utc(2026, 11, 9, 3, 0, 0, 0): "yes", utc(2026, 11, 5, 3, 0, 0, 0): "no", utc(2026, 11, 20, 3, 0, 0, 0): "unknown",
	} {
		f := newFixture(t, "", nil)
		f.setRepository("b2:bucket:nas")
		f.ran("ok", "OK", finished)
		f.evidence(map[string]string{"successful": "yes", "current": want})
	}
}

func TestCleanupThatAnEarlierRunLeftIsReported(t *testing.T) {
	f := newFixture(t, "", nil)
	f.setRepository("b2:bucket:nas")
	state, tree := filepath.Join(f.root, "runtime-state.json"), filepath.Join(f.root, "tree")
	if row := rowsOf(f.status())["cleanup"]; row != nil {
		t.Fatalf("nothing remains, but: %v", row)
	}
	f.write(state, `{"schemaVersion":1,"snapshots":[{"dataset":"tank/a","name":"nas-v2-restic-1-1"}],"nativeDumps":[]}`)
	row := rowsOf(f.status())["cleanup"]
	if row["summary"] != "Incomplete" || !strings.Contains(row["detail"].(string), "tank/a@nas-v2-restic-1-1") {
		t.Fatalf("row = %v", row)
	}
	f.write(state, "{broken")
	if row := rowsOf(f.status())["cleanup"]; row["summary"] != "Blocked" || row["state"] != "attention" {
		t.Fatalf("row = %v", row)
	}
	f.write(tree, "")
	started := now().Add(-time.Hour)
	if err := os.Chtimes(state, started, started); err != nil {
		t.Fatal(err)
	}
	if row := rowsOf(f.status())["cleanup"]; row != nil {
		t.Fatalf("a running backup owns its snapshots: %v", row)
	}
	started = now().Add(-maxRunTime - time.Hour)
	if err := os.Chtimes(state, started, started); err != nil {
		t.Fatal(err)
	}
	if row := rowsOf(f.status())["cleanup"]; row["summary"] != "Blocked" {
		t.Fatalf("a dead run hides what it left behind its tree: %v", row)
	}
}

// The names that hangar-run builds for the same definitions; its own tests
// compare them with the ones of the page.
func TestRepositoryReferenceMatchesTheRunner(t *testing.T) {
	for _, tc := range []struct {
		file repositoryFile
		want string
	}{
		{repositoryFile{Kind: "local", Path: "/mnt/a"}, "/mnt/a"},
		{repositoryFile{Kind: "sftp", User: "u", Host: "h", Path: "/p"}, "sftp:u@h:/p"},
		{repositoryFile{Kind: "sftp", Host: "h", Path: "p"}, "sftp:h:p"},
		{repositoryFile{Kind: "rest", URL: "https://h/x"}, "rest:https://h/x"},
		{repositoryFile{Kind: "s3", Endpoint: "h", Bucket: "b", Prefix: "p"}, "s3:h/b/p"},
		{repositoryFile{Kind: "s3", Endpoint: "h", Bucket: "b"}, "s3:h/b"},
		{repositoryFile{Kind: "b2", Bucket: "b", Prefix: "p"}, "b2:b:p"},
		{repositoryFile{Kind: "gs", Bucket: "b"}, "gs:b"},
		{repositoryFile{Kind: "azure", Container: "c", Prefix: "p"}, "azure:c:p"},
		{repositoryFile{Kind: "rclone", Remote: "r"}, "rclone:r:"},
		{repositoryFile{Kind: "rclone", Remote: "r", Prefix: "p"}, "rclone:r:p"},
	} {
		if got, ok := tc.file.reference(); !ok || got != tc.want {
			t.Errorf("%+v = %q, %v", tc.file, got, ok)
		}
	}
	for _, kind := range []string{"local", "sftp", "rest", "s3", "b2", "gs", "azure", "rclone", "tape"} {
		if got, ok := (repositoryFile{Kind: kind}).reference(); ok {
			t.Errorf("an empty %s repository is %q", kind, got)
		}
	}
}

func TestJobsReadAlsoAboveAndBelow(t *testing.T) {
	job := backupJob{Sources: []backupSource{{Paths: []string{"/tank/shares/"}}}}
	if !job.reads("/tank") || !job.reads("/tank/shares/x") || job.reads("/tankfoo") || job.holdsSystem("/tank/shares/x") {
		t.Error("reads")
	}
	if slices.ContainsFunc([]string{"", "../x", "A", ".x"}, hangarID) || !hangarID("nas-2") {
		t.Error("hangarID")
	}
	if backuprule.Both(backuprule.Yes, backuprule.Unknown) != backuprule.Unknown {
		t.Error("Both")
	}
}

func TestUserFilesNeedARecentCopyElsewhere(t *testing.T) {
	f := newFixture(t, "", nil)
	f.place("hangar/repos/cloud.json", definition("b2:bucket:nas"))
	f.place("hangar/repos/cloud.key", "secret")
	f.place("hangar/repos/pool.json", definition("/tank/backups/restic"))
	f.place("hangar/repos/pool.key", "secret")
	expect := func(state, summary string) {
		t.Helper()
		if row := rowsOf(f.status())["user-files"]; row["state"] != state || row["summary"] != summary {
			t.Errorf("%v, want %s, %s", row, state, summary)
		}
	}
	ran := func(job, repository, status string, finished time.Time) {
		t.Helper()
		identity := f.loaded().destination(repository, ParseMountinfo(mountinfoFixture)).identity
		record := map[string]any{"status": status, "kind": "OK", "finished": finished.Unix(), "repository": identity}
		if status == "ok" {
			record["last_complete"] = map[string]any{"finished": finished.Unix(), "repository": identity}
		}
		f.place("state/"+job+".json", record)
	}
	expect("attention", "No second copy")
	f.job("local", "pool", "/tank/shares")
	ran("local", "pool", "ok", now())
	expect("attention", "No second copy")
	f.job("photos", "cloud", "/tank/shares/photos")
	expect("unavailable", "Unknown")
	ran("photos", "cloud", "failed", now())
	f.place("hangar/jobs/local.json", map[string]any{"enabled": false})
	expect("attention", "Out of date")
	ran("photos", "cloud", "ok", now().Add(-30*day))
	expect("attention", "Out of date")
	ran("photos", "cloud", "ok", now())
	expect("ok", "Own job")
}

func TestAReplicaInThePoolIsNoIndependentCopy(t *testing.T) {
	t.Setenv("NAS_STORAGE_BACKEND", "btrfs")
	mounts := ParseMountinfo(strings.Join([]string{
		"22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda2 rw",
		"40 22 0:40 /nas /tank rw shared:20 - btrfs /dev/vda rw,subvol=/nas",
		"41 22 0:40 /replicas /srv/replicas rw shared:21 - btrfs /dev/vda rw,subvol=/replicas",
		"42 22 0:41 / /mnt/usb rw shared:22 - btrfs /dev/sdd1 rw,subvol=/",
	}, "\n"))
	directory := t.TempDir()
	pool, usb := filepath.Join(directory, "pool"), filepath.Join(directory, "usb")
	if err := errors.Join(os.Symlink("/tank/replicas", pool), os.Symlink("/mnt/usb/nas", usb)); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]bool{
		"": false, "tank/copy": false, "backup/nas": true, "host:tank/nas": true, "root@host:/srv/nas": true, "localhost:/srv/nas": false,
		"/tank/copy": false, "/srv/replicas/nas": false, pool: false, "/mnt/usb/nas": true, usb: true, "/mnt/unplugged/nas": false,
	} {
		root, err := syspath.NewAbs("/tank")
		if err != nil {
			t.Fatal(err)
		}
		records, err := syspath.NewAbs(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		policy := &Policy{StoragePool: "tank", StorageRoot: root, ReplicationTarget: target, RecordDirectory: records}
		if got := BackupStatus(policy, mounts).IndependentCopyConfigured; got != want {
			t.Errorf("%q: %v", target, got)
		}
		if target == "" {
			continue
		}
		// A replica that ran is no copy elsewhere when its place is not.
		runs, err := policyRuns(policy, "replication")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runs.Start(time.Time{}); err != nil {
			t.Fatal(err)
		}
		if _, err := runs.Finish(success(), time.Time{}); err != nil {
			t.Fatal(err)
		}
		if got := BackupStatus(policy, mounts).Evidence.Independent; (backuprule.Evidence(got) == backuprule.Yes) != want {
			t.Errorf("%q after a run: independent = %v", target, got)
		}
	}
}

// A directory without the read permission takes files but cannot be synced.
func TestAnUnsyncedResultStillEndsTheAttempt(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	records, err := syspath.NewAbs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runs, err := policyRuns(&Policy{StoragePool: "tank", RecordDirectory: records}, "replication")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runs.Start(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(records.String(), 0o300); err != nil { // #nosec G302 -- a directory needs search permission
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(records.String(), 0o700) }) // #nosec G302 -- a directory needs search permission
	record, err := runs.Finish(success(), time.Time{})
	if record == nil || err == nil {
		t.Fatalf("%+v, %v", record, err)
	}
	if runs.record() == nil || readAttempt(runs) != nil {
		t.Errorf("result %+v, attempt %+v", runs.record(), readAttempt(runs))
	}
}
