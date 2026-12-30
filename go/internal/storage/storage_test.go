package storage

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// answering gives every command the same answer and records what it was asked.
func answering(result Result, err error) (Backend, *[]string) {
	asked := &[]string{}
	return Open(storageplanrule.ZFS, func(argv ...string) (Result, error) {
		*asked = append(*asked, strings.Join(argv, " "))
		return result, err
	}), asked
}

func TestAnUnknownBackendAnswersNothing(t *testing.T) {
	backend := Open("unknown", func(...string) (Result, error) {
		t.Fatal("asked ZFS about another backend")
		return Result{}, nil
	})
	if _, err := backend.PoolPresent("tank"); err == nil {
		t.Fatal("no error")
	}
}

func TestExistenceIsOnlyDecidedByAClearAnswer(t *testing.T) {
	for _, test := range []struct {
		result  Result
		err     error
		present bool
		fails   bool
	}{
		{result: Result{}, present: true},
		{result: Result{Code: 1, Stderr: "cannot open 'tank': no such pool\n"}},
		{result: Result{Code: 1, Stderr: "cannot open 'tank/nas': dataset does not exist\n"}},
		{result: Result{Code: 1}},
		{result: Result{Code: 1, Stderr: "permission denied"}, fails: true},
		{result: Result{Code: 2}, fails: true},
		{err: errors.New("no zpool"), fails: true},
	} {
		backend, asked := answering(test.result, test.err)
		pool, poolErr := backend.PoolPresent("tank")
		volume, volumeErr := backend.VolumePresent("tank/nas")
		if pool != test.present || volume != test.present || (poolErr != nil) != test.fails || (volumeErr != nil) != test.fails {
			t.Errorf("%+v: %v %v, %v %v", test, pool, poolErr, volume, volumeErr)
		}
		if !slices.Equal(*asked, []string{"zpool list -H tank", "zfs list -H tank/nas"}) {
			t.Errorf("asked %q", *asked)
		}
	}
}

func TestVolumeQuestions(t *testing.T) {
	for answer, want := range map[string]string{"off\n": "", "aes-256-gcm\n": "aes-256-gcm"} {
		backend, _ := answering(Result{Stdout: answer}, nil)
		if got, err := backend.VolumeEncryption("tank/nas"); err != nil || got != want {
			t.Errorf("%q: %q, %v", answer, got, err)
		}
	}
	for answer, want := range map[string]VolumeState{
		"yes\navailable\n": {Mounted: true}, "no\nunavailable\n": {Locked: true}, "no\n-\n": {},
	} {
		backend, _ := answering(Result{Stdout: answer}, nil)
		if got, err := backend.VolumeState("tank/nas"); err != nil || got != want {
			t.Errorf("%q: %+v, %v", answer, got, err)
		}
	}
	backend, _ := answering(Result{Stdout: "yes\n"}, nil)
	if _, err := backend.VolumeState("tank/nas"); !errors.Is(err, ErrAnswer) {
		t.Errorf("a half answer: %v", err)
	}
	backend, _ = answering(Result{Code: 1, Stderr: "boom\n"}, nil)
	if _, err := backend.VolumeState("tank/nas"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("a failure: %v", err)
	}
	if err := backend.ListVolumes(); err == nil {
		t.Error("volumes that cannot be listed")
	}
}

func TestPools(t *testing.T) {
	backend, _ := answering(Result{Stdout: "tank\tONLINE\t40%\nold\tDEGRADED\t-\nbad\tSUSPENDED\t-\n"}, nil)
	pools, err := backend.Pools()
	want := []Pool{{"tank", Online, "ONLINE", 40}, {"old", Degraded, "DEGRADED", -1}, {"bad", Unusable, "SUSPENDED", -1}}
	if err != nil || !slices.Equal(pools, want) {
		t.Errorf("%+v, %v", pools, err)
	}
	backend, _ = answering(Result{Stdout: "tank ONLINE\n"}, nil)
	if _, err := backend.Pools(); !errors.Is(err, ErrAnswer) {
		t.Errorf("a line without its capacity: %v", err)
	}
	backend, _ = answering(Result{}, errors.New("no zpool"))
	if _, err := backend.Pools(); err == nil {
		t.Error("no error")
	}
}

// status is an answer of zpool status -j with these groups.
func status(groups, classes string) string {
	return `{"output_version":{"command":"zpool status","vers_major":0,"vers_minor":1},"pools":{"tank":{"name":"tank","state":"ONLINE",
		"vdevs":{"tank":{"name":"tank","vdev_type":"root","vdevs":{` + groups + `}}}` + classes + `}}}`
}

func TestLayoutIsAsRedundantAsItsWeakestGroup(t *testing.T) {
	const (
		disk   = `"a":{"name":"a","vdev_type":"disk","path":"/dev/a"}`
		mirror = `"mirror-0":{"vdev_type":"mirror","vdevs":{"b":{"vdev_type":"disk","path":"/dev/b"},"c":{"vdev_type":"disk","path":"/dev/c"}}}`
		raidz  = `"raidz1-0":{"name":"raidz1-0","vdev_type":"raidz","vdevs":{"d":{"vdev_type":"disk","path":"/dev/d"},
			"spare-1":{"vdev_type":"spare","vdevs":{"e":{"vdev_type":"disk","path":"/dev/e"},"f":{"vdev_type":"disk","path":"/dev/f"}}}}}`
	)
	for _, test := range []struct {
		groups, classes string
		want            Layout
	}{
		{disk, "", Layout{storageplanrule.NoRedundancy, []string{"/dev/a"}}},
		{mirror, "", Layout{storageplanrule.Mirror, []string{"/dev/b", "/dev/c"}}},
		{raidz, "", Layout{storageplanrule.Parity, []string{"/dev/d", "/dev/e", "/dev/f"}}},
		{`"draid1:1d:3c:0s-0":{"name":"draid1:1d:3c:0s-0","vdev_type":"draid","vdevs":{` + disk + `}}`, "", Layout{storageplanrule.Parity, []string{"/dev/a"}}},
		{mirror + "," + disk, "", Layout{storageplanrule.NoRedundancy, []string{"/dev/a", "/dev/b", "/dev/c"}}},
		{mirror, `,"special":{` + disk + `}`, Layout{storageplanrule.NoRedundancy, []string{"/dev/a", "/dev/b", "/dev/c"}}},
		{mirror + `,"hole-1":{"vdev_type":"hole"}`, `,"logs":{` + disk + `}`, Layout{storageplanrule.Mirror, []string{"/dev/b", "/dev/c"}}},
	} {
		backend, asked := answering(Result{Stdout: status(test.groups, test.classes)}, nil)
		got, err := backend.Layout("tank")
		if err != nil || !reflect.DeepEqual(got, test.want) || (*asked)[0] != "zpool status -j --json-int tank" {
			t.Errorf("%s: %+v, %v", test.groups, got, err)
		}
	}
	for _, answer := range []string{"", "pool: tank", "{}", status("", "")} {
		backend, _ := answering(Result{Stdout: answer}, nil)
		if _, err := backend.Layout("tank"); !errors.Is(err, ErrAnswer) {
			t.Errorf("%q: %v", answer, err)
		}
	}
}

func TestSnapshots(t *testing.T) {
	backend, asked := answering(Result{Stdout: "tank/nas@a\ntank/nas@b\n"}, nil)
	names, err := backend.Snapshots("tank/nas")
	if err != nil || !slices.Equal(names, []string{"tank/nas@a", "tank/nas@b"}) {
		t.Errorf("%q, %v", names, err)
	}
	if err := errors.Join(backend.CreateSnapshot("tank/nas", "c"), backend.DestroySnapshot("tank/nas", "c")); err != nil {
		t.Error(err)
	}
	if want := []string{"zfs snapshot tank/nas@c", "zfs destroy tank/nas@c"}; !slices.Equal((*asked)[1:], want) {
		t.Errorf("asked %q", *asked)
	}
	backend, _ = answering(Result{}, nil)
	if names, err := backend.Snapshots("tank/nas"); err != nil || len(names) != 0 {
		t.Errorf("%q, %v", names, err)
	}
}

func TestNewestSnapshots(t *testing.T) {
	backend, _ := answering(Result{Stdout: "200\ttank/nas@b c\n100\ttank/nas@a\n"}, nil)
	found, err := backend.NewestSnapshots("tank/nas")
	if want := []Snapshot{{"b c", time.Unix(200, 0)}, {"a", time.Unix(100, 0)}}; err != nil || !slices.Equal(found, want) {
		t.Errorf("%v, %v", found, err)
	}
	backend, _ = answering(Result{Stdout: "200\ttank/other@b\n"}, nil)
	if _, err := backend.NewestSnapshots("tank/nas"); !errors.Is(err, ErrAnswer) {
		t.Error(err)
	}
}

func TestZoneModelOfADisk(t *testing.T) {
	root := t.TempDir()
	disk := filepath.Join(root, "devices/sda")
	numbers := filepath.Join(root, "dev/block")
	for _, dir := range []string{filepath.Join(disk, "queue"), filepath.Join(disk, "sda1"), numbers} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(
		os.Symlink("../../devices/sda", filepath.Join(numbers, "8:0")),
		os.Symlink("../../devices/sda/sda1", filepath.Join(numbers, "8:1")),
		os.WriteFile(filepath.Join(disk, "sda1/partition"), []byte("1\n"), 0o600),
	); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		attribute string
		want      storageplanrule.Zones
	}{{"none\n", storageplanrule.Conventional}, {"host-managed\n", storageplanrule.HostManaged}, {"\n", storageplanrule.ZonesUnknown}} {
		if err := os.WriteFile(filepath.Join(disk, "queue/zoned"), []byte(test.attribute), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, number := range []string{"8:0", "8:1"} {
			if got, err := ReadZones(numbers, number); err != nil || got != test.want {
				t.Errorf("%s %q: %s, %v", number, test.attribute, got, err)
			}
		}
	}
	if err := os.Remove(filepath.Join(disk, "queue/zoned")); err != nil {
		t.Fatal(err)
	}
	for _, number := range []string{"8:0", "8:2"} {
		if got, err := ReadZones(numbers, number); err == nil || got != storageplanrule.ZonesUnknown {
			t.Errorf("%s without the attribute: %s, %v", number, got, err)
		}
	}
}

func TestDeviceNumberNeedsABlockDevice(t *testing.T) {
	for _, path := range []string{"/dev/null", t.TempDir(), "/dev/missing"} {
		if number, err := DeviceNumber(path); err == nil {
			t.Errorf("%s has the number %s", path, number)
		}
	}
	if _, err := DeviceNumber("/dev/missing"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing device: %v", err)
	}
}

func TestEveryRefusalHasAReason(t *testing.T) {
	if Explain(storageplanrule.PoolAllowed) != "" {
		t.Error("an allowed pool has a reason")
	}
	seen := map[string]bool{}
	for verdict := storageplanrule.BackendUnknown; verdict <= storageplanrule.SizesDiffer+1; verdict++ {
		reason := Explain(verdict)
		if reason == "" || seen[reason] {
			t.Errorf("%d: %q", verdict, reason)
		}
		seen[reason] = true
	}
}

func TestANewVolumeGetsTheSettingsOfTheOther(t *testing.T) {
	backend, asked := answering(Result{Stdout: "recordsize\t16384\nquota\t1073741824\n"}, nil)
	settings, err := backend.VolumeSettings("tank/app")
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.CreateVolume("tank/copy", "/tank/copy", settings); err != nil {
		t.Fatal(err)
	}
	if want := "zfs create -o mountpoint=/tank/copy -o recordsize=16384 -o quota=1073741824 tank/copy"; (*asked)[1] != want {
		t.Errorf("asked %q, want %q", (*asked)[1], want)
	}
	backend, _ = answering(Result{Stdout: "recordsize"}, nil)
	if _, err := backend.VolumeSettings("tank/app"); !errors.Is(err, ErrAnswer) {
		t.Errorf("unexpected answer: %v", err)
	}
}

func TestDestroyVolumeOnlyRefusesRecursiveZFSDestroy(t *testing.T) {
	backend, asked := answering(Result{}, nil)
	if err := backend.DestroyVolumeOnly("tank/copy"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"zfs destroy tank/copy"}; !slices.Equal(*asked, want) {
		t.Fatalf("asked %q, want %q", *asked, want)
	}
}
