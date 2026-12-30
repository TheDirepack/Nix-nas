package storage

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// scripted answers each command by its words, and records them.
func answeredBy(t *testing.T, answers map[string]Result) (Backend, *[]string) {
	t.Helper()
	return scriptedWithPrograms(t, Programs{FingerprintProperty: "org.nixos:key"}, answers)
}

func scriptedWithPrograms(t *testing.T, programs Programs, answers map[string]Result) (Backend, *[]string) {
	t.Helper()
	asked := &[]string{}
	return OpenWith(storageplanrule.ZFS, func(argv ...string) (Result, error) {
		line := strings.Join(argv, " ")
		*asked = append(*asked, line)
		for prefix, result := range answers {
			if strings.HasPrefix(line, prefix) {
				return result, nil
			}
		}
		t.Errorf("unexpected command %q", line)
		return Result{Code: 127}, nil
	}, programs), asked
}

func mountAnswers(overrides map[string]Result) map[string]Result {
	answers := map[string]Result{
		"mountpoint --quiet -- /tank": {},
		"findmnt":                     {Stdout: "tank/nas zfs /tank\n"},
		"zfs get -H -o value mountpoint,mounted tank/nas":                                           {Stdout: "/tank\nyes\n"},
		"zfs get -H -o value encryption tank/nas":                                                   {Stdout: "aes-256-gcm\n"},
		"zfs get -H -o value encryptionroot,keyformat,keylocation,keystatus,org.nixos:key tank/nas": {Stdout: "tank/nas\nhex\nfile:///run/key\navailable\nabc\n"},
		"zfs get -H -r -t filesystem,volume -o name,value encryption tank/nas":                      {Stdout: "tank/nas\taes-256-gcm\ntank/nas/app\taes-256-gcm\n"},
	}
	for prefix, result := range overrides {
		for known := range answers {
			if strings.HasPrefix(known, prefix) {
				delete(answers, known)
			}
		}
		answers[prefix] = result
	}
	return answers
}

func want(encrypted *bool, fingerprint func() (string, error)) Mounted {
	return Mounted{Mountpoint: "/tank", Encrypted: encrypted, KeyFile: "/run/key", StagedFingerprint: fingerprint}
}

func fingerprint(value string) func() (string, error) {
	return func() (string, error) { return value, nil }
}

func TestAMountedAndUnlockedVolumePasses(t *testing.T) {
	yes := true
	backend, _ := answeredBy(t, mountAnswers(nil))
	if err := backend.CheckMount("tank/nas", want(&yes, fingerprint("abc"))); err != nil {
		t.Fatal(err)
	}
	if err := backend.CheckMount("tank/nas", want(nil, fingerprint("abc"))); err != nil {
		t.Fatal(err)
	}
}

func TestAPlainVolumeNeedsNoKey(t *testing.T) {
	no := false
	backend, asked := answeredBy(t, mountAnswers(map[string]Result{"zfs get -H -o value encryption tank/nas": {Stdout: "off\n"}}))
	called := func() (string, error) {
		t.Error("the staged key was read for a plain volume")
		return "", nil
	}
	if err := backend.CheckMount("tank/nas", want(&no, called)); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(*asked, func(line string) bool { return strings.Contains(line, "keystatus") }) {
		t.Errorf("asked about keys: %q", *asked)
	}
}

func TestTheMountGuardRefusesWhatIsNotExactlyRight(t *testing.T) {
	yes, no := true, false
	for name, test := range map[string]struct {
		overrides   map[string]Result
		encrypted   *bool
		fingerprint string
		reason      string
	}{
		"no mount point":               {map[string]Result{"mountpoint": {Code: 1}}, nil, "abc", "not a mount point"},
		"another source":               {map[string]Result{"findmnt": {Stdout: "tank/other zfs /tank\n"}}, nil, "abc", "not visibly backed"},
		"another file system":          {map[string]Result{"findmnt": {Stdout: "tank/nas ext4 /tank\n"}}, nil, "abc", "not visibly backed"},
		"another mountpoint":           {map[string]Result{"zfs get -H -o value mountpoint,mounted": {Stdout: "/elsewhere\nyes\n"}}, nil, "abc", "mountpoint=/tank"},
		"not mounted":                  {map[string]Result{"zfs get -H -o value mountpoint,mounted": {Stdout: "/tank\nno\n"}}, nil, "abc", "mounted=yes"},
		"plain but reviewed encrypted": {map[string]Result{"zfs get -H -o value encryption tank/nas": {Stdout: "off\n"}}, &yes, "abc", "reviewed"},
		"encrypted but reviewed plain": {nil, &no, "abc", "reviewed"},
		"another encryption root":      {map[string]Result{"zfs get -H -o value encryptionroot": {Stdout: "tank\nhex\nfile:///run/key\navailable\nabc\n"}}, nil, "abc", "own ZFS encryption root"},
		"another key format":           {map[string]Result{"zfs get -H -o value encryptionroot": {Stdout: "tank/nas\npassphrase\nfile:///run/key\navailable\nabc\n"}}, nil, "abc", "keyformat=hex"},
		"another key location":         {map[string]Result{"zfs get -H -o value encryptionroot": {Stdout: "tank/nas\nhex\nfile:///tmp/key\navailable\nabc\n"}}, nil, "abc", "keylocation=file:///run/key"},
		"key not loaded":               {map[string]Result{"zfs get -H -o value encryptionroot": {Stdout: "tank/nas\nhex\nfile:///run/key\nunavailable\nabc\n"}}, nil, "abc", "not loaded"},
		"another key":                  {nil, nil, "def", "fingerprint"},
		"no fingerprint":               {map[string]Result{"zfs get -H -o value encryptionroot": {Stdout: "tank/nas\nhex\nfile:///run/key\navailable\n-\n"}}, nil, "abc", "fingerprint"},
		"a plain dataset below":        {map[string]Result{"zfs get -H -r": {Stdout: "tank/nas\taes-256-gcm\ntank/nas/app\toff\n"}}, &yes, "abc", "tank/nas/app is not encrypted"},
		"a plain volume below":         {map[string]Result{"zfs get -H -r": {Stdout: "tank/nas\taes-256-gcm\ntank/nas/vm\toff\n"}}, nil, "abc", "tank/nas/vm is not encrypted"},
	} {
		backend, _ := answeredBy(t, mountAnswers(test.overrides))
		err := backend.CheckMount("tank/nas", want(test.encrypted, fingerprint(test.fingerprint)))
		if err == nil || !strings.Contains(err.Error(), test.reason) {
			t.Errorf("%s: %v, want %q", name, err, test.reason)
		}
	}
}

func TestAnAnswerThatCannotBeReadFailsTheMountGuard(t *testing.T) {
	backend, _ := answeredBy(t, mountAnswers(map[string]Result{"zfs get -H -o value encryptionroot": {Stdout: "tank/nas\nhex\n"}}))
	if err := backend.CheckMount("tank/nas", want(nil, fingerprint("abc"))); !errors.Is(err, ErrAnswer) {
		t.Errorf("a short answer: %v", err)
	}
	backend, _ = answeredBy(t, mountAnswers(map[string]Result{"findmnt": {Code: 1, Stderr: "boom"}}))
	if err := backend.CheckMount("tank/nas", want(nil, fingerprint("abc"))); err == nil {
		t.Error("findmnt failed")
	}
	backend, _ = answeredBy(t, mountAnswers(nil))
	if err := backend.CheckMount("tank/nas", want(nil, func() (string, error) { return "", errors.New("no key") })); err == nil {
		t.Error("the staged key could not be read")
	}
}

func TestCheckPoolNamesTheDisksThatAreNotInOrder(t *testing.T) {
	const mirror = `"mirror-0":{"name":"mirror-0","vdev_type":"mirror","state":"DEGRADED","vdevs":{
		"b":{"vdev_type":"disk","path":"/dev/b","state":"ONLINE"},"c":{"vdev_type":"disk","path":"/dev/c","state":"UNAVAIL"}}}`
	backend, _ := answeredBy(t, map[string]Result{"zpool status": {Stdout: strings.Replace(
		strings.Replace(status(mirror, ""), `"state":"ONLINE",
		"vdevs":{"tank"`, `"state":"DEGRADED","status":"One or more devices could not be used.","error_count":2,
		"vdevs":{"tank"`, 1), `"error_count":2`, `"error_count":2`, 1)}})
	report, err := backend.CheckPool("tank")
	if err != nil || report.OK() || len(report.Problems) != 2 || !strings.Contains(report.Problems[0], "DEGRADED") ||
		!slices.Equal(report.Devices, []string{"mirror-0: DEGRADED", "/dev/c: UNAVAIL"}) {
		t.Errorf("%+v, %v", report, err)
	}
	backend, _ = answeredBy(t, map[string]Result{"zpool status": {Stdout: status(strings.ReplaceAll(`"a":{"name":"a","vdev_type":"disk","path":"/dev/a","state":"ONLINE"}`, "\n", ""), "")}})
	report, err = backend.CheckPool("tank")
	if err != nil || !report.OK() || report.Summary != "pool tank is ONLINE" || len(report.Devices) != 0 {
		t.Errorf("%+v, %v", report, err)
	}
	if _, err := backend.CheckPool("other"); err == nil {
		t.Error("a pool that is not there")
	}
	backend, _ = answeredBy(t, map[string]Result{"zpool status": {Stdout: status(`"a":{"name":"a","vdev_type":"disk","path":"/dev/a","state":"ONLINE","checksum_errors":3}`, "")}})
	report, err = backend.CheckPool("tank")
	if err != nil || len(report.Problems) != 1 || !slices.Equal(report.Devices, []string{"/dev/a: 3 device error(s)"}) {
		t.Errorf("a disk that works with errors: %+v, %v", report, err)
	}
}

func TestCheckCapacityWarnsFromEightyPercent(t *testing.T) {
	for answer, ok := range map[string]bool{"tank\tONLINE\t79%\n": true, "tank\tONLINE\t80%\n": false, "tank\tONLINE\t95%\n": false} {
		backend, _ := answeredBy(t, map[string]Result{"zpool list": {Stdout: answer}})
		report, err := CheckCapacity(backend, "tank")
		if err != nil || report.OK() != ok {
			t.Errorf("%q: %+v, %v", answer, report, err)
		}
	}
	for _, answer := range []string{"tank\tONLINE\t-\n", "other\tONLINE\t10%\n"} {
		backend, _ := answeredBy(t, map[string]Result{"zpool list": {Stdout: answer}})
		if _, err := CheckCapacity(backend, "tank"); err == nil {
			t.Errorf("%q gave a verdict", answer)
		}
	}
}

func TestScrubAndSnapshotsOfATree(t *testing.T) {
	backend, asked := answeredBy(t, map[string]Result{"zpool scrub": {}, "zfs snapshot": {}})
	if err := errors.Join(backend.Scrub("tank"), backend.CreateSnapshots("tank/nas", "manual-1")); err != nil {
		t.Fatal(err)
	}
	if want := []string{"zpool scrub tank", "zfs snapshot -r tank/nas@manual-1"}; !slices.Equal(*asked, want) {
		t.Errorf("asked %q", *asked)
	}
}

// sanoidProbe is a Run that records the policy that Sanoid was started with.
func sanoidProbe(t *testing.T, result Result) (Backend, *[]string, *string) {
	t.Helper()
	template := filepath.Join(t.TempDir(), "template.conf")
	if err := os.WriteFile(template, []byte("[template_production]\nhourly=24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	asked, policy := &[]string{}, new(string)
	backend := OpenWith(storageplanrule.ZFS, func(argv ...string) (Result, error) {
		*asked = append(*asked, strings.Join(argv, " "))
		at := slices.Index(argv, "--configdir")
		if at < 0 || at+1 >= len(argv) {
			t.Errorf("no --configdir in %q", argv)
			return result, nil
		}
		raw, err := os.ReadFile(filepath.Join(argv[at+1], "sanoid.conf"))
		if err != nil {
			t.Errorf("no policy in %q: %v", argv, err)
		}
		*policy = string(raw)
		return result, nil
	}, Programs{
		Sanoid: "/bin/sanoid", SanoidTemplate: template,
		SanoidCacheDir: "/var/cache/nas-storage-snapshots", SanoidRunDir: "/run/nas-storage-snapshots",
		SnapshotExisting: []string{"tank/nas/old", "tank/media"},
	})
	return backend, asked, policy
}

func TestScheduledSnapshotsAreTakenRecursively(t *testing.T) {
	backend, asked, policy := sanoidProbe(t, Result{})
	if err := backend.TakeDueSnapshots("tank/nas"); err != nil {
		t.Fatal(err)
	}
	if len((*asked)) != 1 || !strings.HasPrefix((*asked)[0], "/bin/sanoid --cron --configdir ") ||
		!strings.HasSuffix((*asked)[0], " --cache-dir /var/cache/nas-storage-snapshots --run-dir /run/nas-storage-snapshots") {
		t.Errorf("asked %q", *asked)
	}
	// A dataset of another system below the volume of the NAS keeps its own snapshots.
	want := "[template_production]\nhourly=24\n[tank/nas]\nuse_template=production\nrecursive=zfs\n" +
		"[tank/nas/old]\nuse_template=production\nrecursive=zfs\n[tank/media]\nuse_template=production\nrecursive=zfs\n"
	if *policy != want {
		t.Errorf("policy %q", *policy)
	}
	failing, _, _ := sanoidProbe(t, Result{Code: 2, Stderr: "boom\n"})
	if err := failing.TakeDueSnapshots("tank/nas"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("a failed schedule: %v", err)
	}
}

func TestTheSnapshotCheckDoesNotRecurse(t *testing.T) {
	backend, asked, policy := sanoidProbe(t, Result{Stdout: "OK: all monitored datasets (tank/nas) have fresh snapshots\n"})
	report, err := backend.CheckSnapshots("tank/nas/app")
	if err != nil || !report.OK() || !strings.HasPrefix(report.Summary, "OK:") {
		t.Errorf("%+v, %v", report, err)
	}
	if !strings.HasPrefix((*asked)[0], "/bin/sanoid --monitor-snapshots --force-update --configdir ") ||
		!strings.Contains(*policy, "[tank/nas/app]\nuse_template=production\nrecursive=no\n") ||
		!strings.Contains(*policy, "[tank/nas/old]\nuse_template=production\nrecursive=no\n") {
		t.Errorf("asked %q with policy %q", *asked, *policy)
	}
	stale, _, _ := sanoidProbe(t, Result{Code: 2, Stdout: "CRITICAL: tank/nas newest hourly snapshot is too old\n"})
	if report, err := stale.CheckSnapshots("tank/nas"); err != nil || report.OK() || len(report.Problems) != 1 {
		t.Errorf("%+v, %v", report, err)
	}
	other, _ := answering(Result{}, nil)
	if _, err := other.CheckSnapshots("tank/nas"); err == nil {
		t.Error("a backend without a schedule checked snapshots")
	}
	if err := other.TakeDueSnapshots("tank/nas"); err == nil {
		t.Error("a backend without a schedule took snapshots")
	}
}

func TestReplicationNeverTargetsThePoolOfTheNAS(t *testing.T) {
	programs := Programs{Syncoid: "/bin/syncoid", SyncoidArgs: []string{"--sendoptions=w", "--recursive"}}
	backend, asked := scriptedWithPrograms(t, programs, map[string]Result{"/bin/syncoid": {}})
	if err := backend.Replicate("tank/nas", "backup@host:tank/replicas/nas"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"/bin/syncoid --sendoptions=w --recursive tank/nas backup@host:tank/replicas/nas"}; !slices.Equal(*asked, want) {
		t.Errorf("asked %q", *asked)
	}
	for _, target := range []string{"tank", "tank/replicas", "", "--rsh=evil"} {
		if err := backend.Replicate("tank/nas", target); err == nil || len(*asked) != 1 {
			t.Errorf("%q: %v, asked %q", target, err, *asked)
		}
	}
	plain, _ := answering(Result{}, nil)
	if err := plain.Replicate("tank/nas", "other/nas"); err == nil {
		t.Error("a backend without Syncoid replicated")
	}
}
