package storage

import (
	"reflect"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// recorded is a mirror of disk 1 and the partition of disk 2, which has the
// given state.
func recorded(state string) Backend {
	return Open(storageplanrule.ZFS, func(argv ...string) (Result, error) {
		switch command := strings.Join(argv, " "); {
		case strings.HasPrefix(command, "zpool status"):
			return Result{Stdout: status(`"mirror-0":{"name":"mirror-0","vdev_type":"mirror","vdevs":{
				"a":{"vdev_type":"disk","guid":1,"state":"ONLINE","path":"/dev/disk/by-id/one"},
				"b":{"vdev_type":"disk","guid":2,"state":"`+state+`","path":"/dev/disk/by-id/two-part1"}}}`, "")}, nil
		case strings.HasPrefix(command, "zfs get"):
			return Result{Stdout: "aes-256-gcm\n"}, nil
		case command == "cat /proc/swaps":
			return Result{Stdout: "Filename\n"}, nil
		}
		return Result{Stdout: `{"blockdevices":[
			{"path":"/dev/nas-a","id-link":"one","maj:min":"8:0","type":"disk","mountpoints":[],"size":100,"model":"M1","serial":"S1"},
			{"path":"/dev/nas-b","id-link":"two","maj:min":"8:16","type":"disk","mountpoints":[],"size":200,"model":"M2","serial":"S2","children":[
				{"path":"/dev/nas-b1","id-link":"two-part1","maj:min":"8:17","type":"part","mountpoints":[]}]}]}`}, nil
	})
}

func TestARecordKeepsADiskThatIsGone(t *testing.T) {
	root := t.TempDir()
	whole, err := Describe(recorded("ONLINE"), "tank", "tank/nas", root, Record{})
	want := Record{Backend: "zfs", Pool: "tank", Volume: "tank/nas", Encryption: "aes-256-gcm", Groups: []RecordedGroup{{
		Role: "normal", Layout: "mirror", Disks: []RecordedDisk{
			{ID: "1", Path: "/dev/disk/by-id/one", Model: "M1", Serial: "S1", Size: 100},
			{ID: "2", Path: "/dev/disk/by-id/two", Model: "M2", Serial: "S2", Size: 200},
		},
	}}}
	if err != nil || !reflect.DeepEqual(whole, want) {
		t.Fatalf("%+v, %v", whole, err)
	}
	// The path of the disk now belongs to another one.
	broken, err := Describe(recorded("UNAVAIL"), "tank", "tank/nas", root, whole)
	if err != nil || !reflect.DeepEqual(broken, want) {
		t.Fatalf("%+v, %v", broken, err)
	}
	unknown, err := Describe(recorded("UNAVAIL"), "tank", "tank/nas", root, Record{})
	if disk := unknown.Groups[0].Disks[1]; err != nil || disk.Serial != "" || disk.Path != "/dev/disk/by-id/two-part1" {
		t.Fatalf("%+v, %v", disk, err)
	}
}

func TestDifferencesIgnoreNamesOfDevices(t *testing.T) {
	record := func() Record {
		return Record{Backend: "zfs", Pool: "tank", Volume: "tank/nas", Encryption: "aes-256-gcm", Groups: []RecordedGroup{
			{Role: "normal", Layout: "mirror", Disks: []RecordedDisk{{ID: "2", Path: "/dev/other"}, {ID: "1"}}},
		}}
	}
	for want, change := range map[string]func(*Record){
		"":                  func(*Record) {},
		"file system":       func(r *Record) { r.Backend = "btrfs" },
		"pool dataset":      func(r *Record) { r.Pool, r.Volume = "old", "old/nas" },
		"encryption":        func(r *Record) { r.Encryption = "" },
		"disks":             func(r *Record) { r.Groups[0].Disks[0].ID = "3" },
		"file system disks": func(r *Record) { r.Backend, r.Groups = "btrfs", nil },
		"encryption disks":  func(r *Record) { r.Encryption, r.Groups[0].Layout = "", "raidz1" },
		"pool disks":        func(r *Record) { r.Pool, r.Groups[0].Role = "old", "logs" },
	} {
		stored := record()
		change(&stored)
		got, err := Differences(recorded("ONLINE"), "tank", "tank/nas", stored)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%q: %q, %v", want, got, err)
		}
	}
}
