package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// fixture runs a command against a ZFS that answers by the beginning of the
// command line.
type fixture struct {
	command
	out, err bytes.Buffer
	asked    []string
}

func newFixture(t *testing.T, answers map[string]storage.Result) *fixture {
	t.Helper()
	f := &fixture{}
	f.env = environment{Root: "/tank", KeyFile: filepath.Join(t.TempDir(), "key"), SetupState: filepath.Join(t.TempDir(), "state.json")}
	f.env.FingerprintProperty = "org.nixos:key"
	f.pool, f.volume = "tank", "tank/nas"
	f.sink = sink{&f.out, &f.err}
	f.now = func() time.Time { return time.Date(2026, 12, 28, 3, 4, 5, 0, time.UTC) }
	f.sent = filepath.Join(t.TempDir(), "sent")
	f.backend = storage.OpenWith(storageplanrule.ZFS, func(argv ...string) (storage.Result, error) {
		line := strings.Join(argv, " ")
		f.asked = append(f.asked, line)
		for prefix, result := range answers {
			if strings.HasPrefix(line, prefix) {
				return result, nil
			}
		}
		t.Errorf("unexpected command %q", line)
		return storage.Result{Code: 127}, nil
	}, f.env.Programs)
	return f
}

func mounted(overrides map[string]storage.Result) map[string]storage.Result {
	answers := map[string]storage.Result{
		"mountpoint --quiet -- /tank": {},
		"findmnt":                     {Stdout: "tank/nas zfs /tank\n"},
		"zfs get -H -o value mountpoint,mounted tank/nas": {Stdout: "/tank\nyes\n"},
		"zfs get -H -o value encryption tank/nas":         {Stdout: "off\n"},
	}
	maps := overrides
	for key, value := range maps {
		answers[key] = value
	}
	return answers
}

func TestTheMountGuardFollowsTheReviewedEncryption(t *testing.T) {
	f := newFixture(t, mounted(nil))
	if err := f.mountCheck(nil); err != nil {
		t.Fatalf("no record of a review: %v", err)
	}
	if err := os.WriteFile(f.env.SetupState, []byte(`{"storage":{"encrypted":false}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.mountCheck(nil); err != nil {
		t.Fatalf("a plain volume that was reviewed as plain: %v", err)
	}
	if err := os.WriteFile(f.env.SetupState, []byte(`{"storage":{"encrypted":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.mountCheck(nil); err == nil || !strings.Contains(err.Error(), "reviewed") {
		t.Fatalf("a plain volume that was reviewed as encrypted: %v", err)
	}
	for _, record := range []string{"{", `{"storage":`} {
		if err := os.WriteFile(f.env.SetupState, []byte(record), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := f.mountCheck(nil); err == nil {
			t.Errorf("%q: an unreadable record passed", record)
		}
	}
	if err := f.mountCheck([]string{"extra"}); err == nil {
		t.Error("an argument passed")
	}
}

func TestAnEncryptedVolumeNeedsAKeyThatCanBeRead(t *testing.T) {
	f := newFixture(t, mounted(map[string]storage.Result{
		"zfs get -H -o value encryption tank/nas": {Stdout: "aes-256-gcm\n"},
		"zfs get -H -o value encryptionroot":      {Stdout: "tank/nas\nhex\nfile:///nonexistent/key\navailable\nabc\n"},
	}))
	f.env.KeyFile = "/nonexistent/key"
	if err := f.mountCheck(nil); err == nil {
		t.Fatal("the guard passed without a staged key")
	}
}

func TestStagedFingerprintRefusesAKeyOthersCanRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(strings.Repeat("ab", 32)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := stagedFingerprint(path)(); err == nil {
		t.Fatal("a world-readable key was accepted")
	}
}

func TestSnapshotNamesTheMoment(t *testing.T) {
	f := newFixture(t, map[string]storage.Result{"zfs snapshot": {}})
	if err := f.snapshot(nil); err != nil {
		t.Fatal(err)
	}
	if want := []string{"zfs snapshot -r tank/nas@manual-2026-12-28T03-04-05Z"}; !slices.Equal(f.asked, want) {
		t.Errorf("asked %q", f.asked)
	}
	if !strings.Contains(f.out.String(), "manual-2026-12-28T03-04-05Z") {
		t.Errorf("said %q", f.out.String())
	}
}

func TestScrubStartsOnThePoolOfTheNAS(t *testing.T) {
	f := newFixture(t, map[string]storage.Result{"zpool scrub": {}})
	if err := f.scrub(nil); err != nil || !slices.Equal(f.asked, []string{"zpool scrub tank"}) {
		t.Errorf("%v, asked %q", err, f.asked)
	}
}

func TestReplicationTakesOneSafeTarget(t *testing.T) {
	f := newFixture(t, nil)
	for _, args := range [][]string{nil, {""}, {"-x"}, {"a b"}, {"a", "b"}, {"a\nb"}} {
		if err := f.replicate(args); !errors.As(err, new(badCall)) {
			t.Errorf("%q: %v", args, err)
		}
	}
	if len(f.asked) != 0 {
		t.Errorf("asked %q", f.asked)
	}
}

const degraded = `{"pools":{"tank":{"name":"tank","state":"DEGRADED","status":"A device is gone.","vdevs":{"tank":{"name":"tank","vdev_type":"root","vdevs":{
	"mirror-0":{"name":"mirror-0","vdev_type":"mirror","state":"DEGRADED","vdevs":{"b":{"vdev_type":"disk","path":"/dev/b","state":"ONLINE"},"c":{"vdev_type":"disk","path":"/dev/c","state":"UNAVAIL"}}}}}}}}}`

func alertScript(t *testing.T, code string) (program, record string) {
	t.Helper()
	dir := t.TempDir()
	program, record = filepath.Join(dir, "alert"), filepath.Join(dir, "alerts")
	script := "#!/bin/sh\nprintf '%s|%s\\n' \"$1\" \"$2\" >> " + record + "\nexit " + code + "\n"
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return program, record
}

func TestAFailingPoolAlertsOnceADayForTheSameDisks(t *testing.T) {
	f := newFixture(t, map[string]storage.Result{"zpool status": {Stdout: degraded}})
	var record string
	f.alert, record = alertScript(t, "0")
	count := func() int {
		raw, _ := os.ReadFile(record)
		return strings.Count(string(raw), "A storage pool needs attention")
	}
	for round, want := range []int{1, 1} {
		if err := f.check([]string{"pool", "--alert"}); !errors.Is(err, errProblems) || count() != want {
			t.Fatalf("round %d: %v, %d alerts", round, err, count())
		}
	}
	if !strings.Contains(f.err.String(), "DEGRADED") || !strings.Contains(f.err.String(), "/dev/c: UNAVAIL") {
		t.Errorf("reported %q", f.err.String())
	}
	raw, _ := os.ReadFile(record)
	if !strings.Contains(string(raw), "/dev/c: UNAVAIL") {
		t.Errorf("the alert does not name the disk: %q", raw)
	}
	f.now = func() time.Time { return time.Date(2026, 12, 29, 3, 0, 0, 0, time.UTC) }
	if err := f.check([]string{"pool", "--alert"}); !errors.Is(err, errProblems) || count() != 2 {
		t.Errorf("the next day: %v, %d alerts", err, count())
	}
	if err := f.check([]string{"pool"}); !errors.Is(err, errProblems) || count() != 2 {
		t.Errorf("without --alert: %v, %d alerts", err, count())
	}
}

func TestAnAlertThatWasNotSentIsTriedAgain(t *testing.T) {
	f := newFixture(t, map[string]storage.Result{"zpool status": {Stdout: degraded}})
	var record string
	f.alert, record = alertScript(t, "1")
	for range 2 {
		if err := f.check([]string{"pool", "--alert"}); !errors.Is(err, errProblems) {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(record)
	if strings.Count(string(raw), "|") != 2 {
		t.Errorf("a failed alert was remembered: %q", raw)
	}
	if _, err := os.Stat(f.sent); !os.IsNotExist(err) {
		t.Errorf("a failed alert left a mark: %v", err)
	}
}

func TestAHealthyPoolSaysSo(t *testing.T) {
	f := newFixture(t, map[string]storage.Result{
		"zpool status": {Stdout: `{"pools":{"tank":{"name":"tank","state":"ONLINE","vdevs":{"tank":{"name":"tank","vdev_type":"root","vdevs":{
			"a":{"name":"a","vdev_type":"disk","path":"/dev/a","state":"ONLINE"}}}}}}}`},
		"zpool list": {Stdout: "tank\tONLINE\t10%\n"},
	})
	for _, kind := range []string{"pool", "capacity"} {
		if err := f.check([]string{kind}); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
	if !strings.Contains(f.out.String(), "pool tank is ONLINE") || !strings.Contains(f.out.String(), "10% full") || f.err.Len() != 0 {
		t.Errorf("said %q, complained %q", f.out.String(), f.err.String())
	}
}

func TestCheckRefusesWhatItDoesNotKnow(t *testing.T) {
	f := newFixture(t, nil)
	for _, args := range [][]string{nil, {"other"}, {"capacity", "--alert"}, {"pool", "--force"}, {"pool", "--alert", "x"}} {
		if err := f.check(args); !errors.As(err, new(badCall)) {
			t.Errorf("%q: %v", args, err)
		}
	}
}

func TestTheCommandNeedsItsConfiguration(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "usage: nas-storage") {
		t.Errorf("no arguments: %d, %q", code, stderr.String())
	}
	t.Setenv("NAS_STORAGE_TOOLS", `{"Unknown":1}`)
	stderr.Reset()
	if code := run([]string{"scrub"}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "invalid storage configuration") {
		t.Errorf("a configuration with an unknown field: %d, %q", code, stderr.String())
	}
	t.Setenv("NAS_STORAGE_TOOLS", `{}`)
	stderr.Reset()
	if code := run([]string{"scrub", "now"}, &stdout, &stderr); code != 2 {
		t.Errorf("an argument: %d, %q", code, stderr.String())
	}
	t.Setenv("NAS_STORAGE_BACKEND", "unknown")
	stderr.Reset()
	if code := run([]string{"scrub"}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "unknown storage backend") {
		t.Errorf("another backend: %d, %q", code, stderr.String())
	}
}
