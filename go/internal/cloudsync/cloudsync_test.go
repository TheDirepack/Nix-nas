package cloudsync

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
)

// fakeRclone prints a prepared list for each side and logs every other call.
const fakeRclone = `#!/bin/sh
for argument; do case "$argument" in "$SHARES"/*) side=source ;; esac; done
[ "$1" = lsjson ] || { echo "$*" >>"$(dirname "$0")/calls"; [ ! -e "$(dirname "$0")/slow" ] || exec sleep 60; exit 0; }
[ ! -e "$(dirname "$0")/${side:-target}.exit" ] || exit "$(cat "$(dirname "$0")/${side:-target}.exit")"
cat "$(dirname "$0")/${side:-target}.json"
`

type fixture struct {
	t                    *testing.T
	root, shares, policy string
	runner               *Runner
	log                  bytes.Buffer
}

func newFixture(t *testing.T, direction string) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{t: t, root: root, shares: filepath.Join(root, "shares"), policy: filepath.Join(root, "policy.json")}
	if err := os.MkdirAll(filepath.Join(f.shares, "family/photos"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.write("rclone", strings.ReplaceAll(fakeRclone, "$SHARES", f.shares))
	if err := os.Chmod(filepath.Join(root, "rclone"), 0o700); err != nil { // #nosec G302 -- the test runs it
		t.Fatal(err)
	}
	f.write("policy.json", `{"schemaVersion":1,"shareRoot":"`+f.shares+`","recordDirectory":"`+root+`/records","tasks":{"photos":{
		"direction":"`+direction+`","folder":"family/photos","dataset":"","remote":"cloud:bucket/photos",
		"maxDelete":10,"maxDeletePercent":50,"maxAgeDays":8}}}`)
	f.write("rclone-config", base64.StdEncoding.EncodeToString([]byte("[cloud]\ntype = s3\n")))
	f.write("mountinfo", "40 22 0:40 /shares "+f.shares+" rw - zfs tank/nas rw\n")
	t.Setenv("NAS_STORAGE_VOLUME", "tank/nas")
	policy, err := LoadPolicy(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	f.runner = &Runner{Policy: policy, Credentials: root, Runtime: root, Mountinfo: filepath.Join(root, "mountinfo"), Log: &f.log}
	t.Setenv("PATH", root+":"+os.Getenv("PATH"))
	return f
}

func (f *fixture) write(name, content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, name), []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) list(side string, names ...string) {
	f.t.Helper()
	files := []map[string]string{}
	for _, name := range names {
		files = append(files, map[string]string{"Path": name})
	}
	raw, err := json.Marshal(files)
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(side+".json", string(raw))
}

func (f *fixture) expect(status int, call string) {
	f.t.Helper()
	if got := f.runner.Run(context.Background(), "photos"); got != status {
		f.t.Fatalf("status %d, want %d: %s", got, status, f.log.String())
	}
	raw, err := os.ReadFile(filepath.Join(f.root, "calls"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		f.t.Fatal(err)
	}
	if call == "" && len(raw) != 0 || !strings.HasPrefix(string(raw), call) {
		f.t.Fatalf("rclone was called with %q, want %q", raw, call)
	}
}

func TestMirrorPassesTheApprovedLimitToRclone(t *testing.T) {
	f := newFixture(t, "mirror")
	f.list("source", "a", "b")
	f.list("target", "a", "b", "old", "older")
	f.expect(0, "sync --delete-after --max-delete 2 "+f.shares+"/family/photos cloud:bucket/photos ")
}

func TestFirstMirrorDeletesNothing(t *testing.T) {
	f := newFixture(t, "mirror")
	f.list("source", "a")
	f.write("target.exit", "3")
	f.expect(0, "sync --delete-after --max-delete 0 ")
}

func TestCopiesNeedNoCount(t *testing.T) {
	newFixture(t, "push").expect(0, "copy ")
	newFixture(t, "pull").expect(0, "copy --update cloud:bucket/photos ")
}

func TestRefusals(t *testing.T) {
	for name, test := range map[string]struct {
		change func(*fixture)
		want   int
	}{
		"empty source":     {func(f *fixture) { f.list("source") }, exitSourceEmpty},
		"unknown source":   {func(f *fixture) { f.write("source.exit", "3") }, exitSourceUnknown},
		"unknown target":   {func(f *fixture) { f.write("target.exit", "1") }, exitTargetUnknown},
		"truncated list":   {func(f *fixture) { f.write("target.json", `[{"Path":"a"}`) }, exitTargetUnknown},
		"nameless file":    {func(f *fixture) { f.write("target.json", `[{"Name":"a"}]`) }, exitTargetUnknown},
		"many deletions":   {func(f *fixture) { f.list("target", "a", "x", "y") }, exitDeletions},
		"other dataset":    {func(f *fixture) { f.write("mountinfo", "1 0 0:1 / / rw - zfs tank rw\n") }, exitDataset},
		"no mount table":   {func(f *fixture) { f.write("mountinfo", "") }, exitDataset},
		"no configuration": {func(f *fixture) { f.write("rclone-config", unconfiguredMarker) }, exitNotConfigured},
		"too long":         {func(f *fixture) { f.write("rclone-config", strings.Repeat("QUJD", maxConfigBytes/4+1)) }, exitNotConfigured},
		"broken base64":    {func(f *fixture) { f.write("rclone-config", "%") }, exitNotConfigured},
		"missing folder":   {func(f *fixture) { _ = os.Remove(f.shares + "/family/photos") }, exitFolder},
		"link in the path": {func(f *fixture) {
			_ = os.Rename(f.shares+"/family", f.shares+"/moved")
			_ = os.Symlink("moved", f.shares+"/family")
		}, exitFolder},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "mirror")
			f.list("source", "a")
			f.list("target", "a")
			test.change(f)
			f.expect(test.want, "")
		})
	}
}

func TestAStopEndsRcloneAndIsNoResult(t *testing.T) {
	f := newFixture(t, "push")
	f.write("slow", "")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if got := f.runner.Run(ctx, "photos"); got != ExitStopped {
		t.Fatalf("status %d: %s", got, f.log.String())
	}

	f.command(0, "start", "SERVICE_RESULT=")
	f.command(0, "record", "SERVICE_RESULT=success", "EXIT_CODE=exited", "EXIT_STATUS=0")
	f.command(0, "start", "SERVICE_RESULT=")
	f.command(0, "record", "SERVICE_RESULT=success", "EXIT_CODE=exited", "EXIT_STATUS=20")
	if got := f.status(time.Now()); got.Current != backuprule.Yes {
		t.Fatalf("the stop replaced the earlier success: %+v", got)
	}
}

func (f *fixture) command(want int, verb string, environ ...string) {
	f.t.Helper()
	if got := Main(context.Background(), []string{verb, "photos"}, append(environ, PolicyEnv+"="+f.policy), &f.log); got != want {
		f.t.Fatalf("%s returned %d: %s", verb, got, f.log.String())
	}
}

func (f *fixture) status(now time.Time) Status {
	f.t.Helper()
	all, err := ReadStatus(f.policy, now)
	if err != nil || len(all) != 1 || all[0].Name != "photos" {
		f.t.Fatalf("%v %v", all, err)
	}
	return all[0]
}

func TestStatus(t *testing.T) {
	f := newFixture(t, "mirror")
	now := time.Now()
	expect := func(at time.Time, current backuprule.Evidence, old bool, detail string) {
		t.Helper()
		if got := f.status(at); got.Current != current || got.Old != old || !strings.Contains(got.Detail, detail) {
			t.Fatalf("%+v", got)
		}
	}
	expect(now, backuprule.Unknown, false, "no run has ended yet")
	f.command(0, "start")
	expect(now, backuprule.Unknown, false, "has no result yet")
	expect(now.AddDate(0, 0, 9), backuprule.No, false, "has no result yet")
	f.command(0, "record", "SERVICE_RESULT=success", "EXIT_CODE=exited", "EXIT_STATUS=0")
	expect(now.Add(time.Minute), backuprule.Yes, false, "succeeded")
	expect(now.AddDate(0, 0, 9), backuprule.No, true, "more than 8 days ago")
	f.command(0, "record", "SERVICE_RESULT=exit-code", "EXIT_CODE=exited", "EXIT_STATUS=25")
	expect(now, backuprule.No, false, "refused")
	f.command(0, "record", "SERVICE_RESULT=exit-code", "EXIT_CODE=exited", "EXIT_STATUS=1")
	expect(now, backuprule.No, false, "journalctl -u nas-cloud-sync-photos")

	if all, err := ReadStatus(filepath.Join(f.root, "absent"), now); err != nil || all != nil {
		t.Fatal(all, err)
	}
	if got := Main(context.Background(), []string{"run", "other"}, []string{PolicyEnv + "=" + f.policy}, &f.log); got != exitUsage {
		t.Fatal(got)
	}
}

func TestPolicyRefusesPathsOutsideTheSharesAndInlineCredentials(t *testing.T) {
	f := newFixture(t, "push")
	raw, err := os.ReadFile(f.policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{"family/photos", "../copyparty/user.d"}, {"family/photos", ""}, {"family/photos", "."}, {"family/photos", "a//b"},
		{"cloud:bucket/photos", ":s3,secret_access_key=x:bucket"}, {"cloud:bucket/photos", "cloud,key=x:bucket"},
		{"cloud:bucket/photos", "/etc"}, {`"push"`, `"both"`}, {`"photos":`, `"../x":`}, {`"schemaVersion":1`, `"schemaVersion":2`},
		{`"maxAgeDays"`, `"unknown"`},
	} {
		f.write("policy.json", strings.Replace(string(raw), change[0], change[1], 1))
		if _, err := LoadPolicy(f.policy); err == nil {
			t.Errorf("accepted %q", change[1])
		}
	}
}

func TestBtrfsCloudSyncMatchesMountRoot(t *testing.T) {
	f := newFixture(t, "push")
	t.Setenv("NAS_STORAGE_BACKEND", "btrfs")
	t.Setenv("NAS_STORAGE_POOL", "tank")
	t.Setenv("NAS_STORAGE_VOLUME", "tank/nas")
	f.write("mountinfo", "40 22 0:40 /nas "+f.shares+" rw - btrfs /dev/mapper/nas-tank-1111 rw,subvol=/nas\n")
	f.expect(0, "copy ")

	// Another subvolume /other must not satisfy tank/nas.
	f.write("mountinfo", "40 22 0:40 /other "+f.shares+" rw - btrfs /dev/mapper/nas-tank-1111 rw,subvol=/other\n")
	if got := f.runner.Run(context.Background(), "photos"); got != exitDataset {
		t.Fatalf("wrong btrfs subvolume returned %d, want %d", got, exitDataset)
	}

	// The kernel says which filesystem has a disk without LUKS2.
	f.runner.Btrfs = filepath.Join(f.root, "sysfs")
	if err := os.MkdirAll(filepath.Join(f.runner.Btrfs, "aaaa/devices/sdx1"), 0o700); err != nil {
		t.Fatal(err)
	}
	f.write("mountinfo", "40 22 0:40 /nas "+f.shares+" rw - btrfs /dev/sdx1 rw,subvol=/nas\n")
	f.write("sysfs/aaaa/label", "usb\n")
	if got := f.runner.Run(context.Background(), "photos"); got != exitDataset {
		t.Fatalf("the same subvolume of another filesystem returned %d, want %d", got, exitDataset)
	}
	f.write("sysfs/aaaa/label", "tank\n")
	f.expect(0, "copy ")
}
