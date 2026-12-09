package main

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// fakeHost records commands; check stands in for the device recheck.
type fakeHost struct {
	command func(stdin *secret.Payload, name string, args ...string) ([]byte, error)
	check   func([]device) error
}

func (h fakeHost) run(stdin *secret.Payload, name string, args ...string) ([]byte, error) {
	return h.command(stdin, name, args...)
}

func (h fakeHost) verify(disks []device) error { return h.check(disks) }

func (h fakeHost) wipe(disks []device, index int) error {
	_, err := h.command(nil, "wipefs", "--all", "--", disks[index].Path)
	return err
}

func (h fakeHost) create(options []string, disks []device) error {
	_, err := h.command(nil, "zpool", createArgs(options, disks)...)
	return err
}

func TestMutationRechecksEveryDeviceAfterWipe(t *testing.T) {
	for _, change := range []string{"replacement", "in-use"} {
		t.Run(change, func(t *testing.T) {
			first := device{Path: "/dev/a", MajorMinor: "8:0", SysPath: "/sys/devices/a", DiskSeq: "12", Size: "100"}
			second := device{Path: "/dev/b", MajorMinor: "8:16", SysPath: "/sys/devices/b", DiskSeq: "13", Size: "100"}
			p := plan{Devices: []device{first, second}, Topology: "mirror", Ashift: 12, WipeDevices: true}
			var calls []string
			run := func(_ *secret.Payload, command string, args ...string) ([]byte, error) {
				calls = append(calls, command+" "+strings.Join(args, " "))
				return nil, nil
			}
			verify := func(disks []device) error {
				if !slices.Equal(disks, p.Devices) {
					t.Fatalf("expected all devices to be rechecked: %v", disks)
				}
				if len(calls) == 2 {
					return errors.New(change)
				}
				return nil
			}
			_, err := applyPlan(p, settings{Pool: "tank", Dataset: "tank/data", Root: "/tank"}, nil, fakeHost{run, verify})
			if err == nil || !strings.Contains(err.Error(), change) ||
				!slices.Equal(calls, []string{"zpool list -H -o name", "wipefs --all -- /dev/a"}) {
				t.Fatalf("mutation continued after device change: calls=%v err=%v", calls, err)
			}
		})
	}
}

func TestRejectOverlappingAndAliasedDevices(t *testing.T) {
	disk := device{Path: "/dev/a", MajorMinor: "8:0", SysPath: "/sys/devices/a", DiskSeq: "10", Size: "100"}
	for _, other := range []device{
		{Path: "/dev/disk/by-id/a", MajorMinor: "8:0", SysPath: disk.SysPath, DiskSeq: "10", Size: "100"},
		{Path: "/dev/a1", MajorMinor: "8:1", SysPath: disk.SysPath + "/a1", DiskSeq: "10", Start: "1", Size: "90"},
	} {
		p := plan{Topology: "mirror", Ashift: 12, Devices: []device{disk, other}}
		if err := p.validate(); err == nil {
			t.Fatalf("accepted overlapping plan: %+v", p)
		}
	}
}

func TestPlainPoolAndDataset(t *testing.T) {
	p := plan{
		Devices:  []device{{Path: "/dev/a", MajorMinor: "8:0", SysPath: "/sys/devices/a", DiskSeq: "12", Size: "100"}},
		Topology: "single", Ashift: 13, WipeDevices: true,
	}
	var calls []string
	run := func(stdin *secret.Payload, command string, args ...string) ([]byte, error) {
		if stdin != nil {
			t.Fatal("plain storage received a password")
		}
		calls = append(calls, command+" "+strings.Join(args, " "))
		return nil, nil
	}
	res, err := applyPlan(p, settings{"tank", "tank/nas", "/tank"}, nil, fakeHost{run, func([]device) error {
		calls = append(calls, "verify")
		return nil
	}})
	want := []string{
		"zpool list -H -o name", "verify", "wipefs --all -- /dev/a", "verify",
		"zpool create -o ashift=13 -O compression=zstd -O atime=off -O xattr=sa -O acltype=posixacl -O mountpoint=none -m none tank /dev/a",
		"zpool set autotrim=on tank", "zfs list -H -o name -r tank", "zfs create -o mountpoint=/tank tank/nas",
		"zfs mount tank/nas", "nas-zfs-mount-check ",
	}
	if err != nil || !res.CreatedPool || !res.CreatedDataset || !slices.Equal(calls, want) {
		t.Fatalf("unexpected apply result %+v, err=%v, calls=%v", res, err, calls)
	}
}

func TestExistingDatasetEncryptionMustMatch(t *testing.T) {
	for _, tc := range []struct {
		encryption string
		selected   bool
	}{{"off", true}, {"aes-256-gcm", false}} {
		calls := 0
		run := func(_ *secret.Payload, command string, args ...string) ([]byte, error) {
			calls++
			switch command + " " + args[0] {
			case "zpool list":
				return []byte("tank\n"), nil
			case "zfs list":
				return []byte("tank\ntank/nas\n"), nil
			case "zfs get":
				return []byte(tc.encryption + "\n"), nil
			default:
				t.Fatalf("unexpected mutation: %s %v", command, args)
				return nil, nil
			}
		}
		_, err := applyPlan(plan{Encrypted: tc.selected}, settings{"tank", "tank/nas", "/tank"}, nil, fakeHost{run, nil})
		if err == nil || !strings.Contains(err.Error(), "does not match the encryption choice") || calls != 3 {
			t.Fatalf("unexpected encryption result: calls=%d err=%v", calls, err)
		}
	}
}

func TestInventoryRejectsUsedBackingDevices(t *testing.T) {
	ro := false
	mount := "/boot"
	child := blockNode{ID: "8:1", Type: "part", ReadOnly: &ro, Mounts: []*string{&mount}}
	disk := blockNode{ID: "8:0", Type: "disk", ReadOnly: &ro, Mounts: []*string{}, Children: []blockNode{child}}
	seen, unsafe := map[string]bool{}, map[string]bool{}
	if err := inspectInventory([]blockNode{disk}, nil, seen, unsafe, nil, false); err != nil {
		t.Fatal(err)
	}
	if !unsafe["8:0"] || !unsafe["8:1"] {
		t.Fatalf("mounted partition and backing disk must both be rejected: %v", unsafe)
	}
}

func TestReadPlanAcceptsOneValidatedObject(t *testing.T) {
	input := strings.NewReader("{\"encrypted\":true}\npassword\n")
	p, err := readPlan(input)
	if err != nil || !p.Encrypted || input.Len() != len("password\n") {
		t.Fatalf("unexpected framed plan: %+v, %v", p, err)
	}
	for _, malformed := range []string{
		"{}", "[]\n", "{\n", "{} {}\n", "{\"command\":\"wipefs\"}\n",
		"{\"wipeDevices\":true}\n", "{\"ashift\":9}\n", strings.Repeat(" ", 128*1024) + "{}\n",
	} {
		if _, err := readPlan(strings.NewReader(malformed)); err == nil {
			t.Fatalf("accepted invalid plan (length %d)", len(malformed))
		}
	}
}

func TestEncryptedDatasetDelegatesPasswordToLifecycleHelper(t *testing.T) {
	password := secret.FromBytes([]byte("database-password"))
	defer password.Destroy()
	payload := secret.Lines(password)
	defer payload.Destroy()
	calls := 0
	run := func(stdin *secret.Payload, name string, args ...string) ([]byte, error) {
		calls++
		switch name {
		case "zpool", "zfs":
			if stdin != nil || args[0] != "list" {
				t.Fatalf("unexpected ZFS command: %s %v", name, args)
			}
			return []byte("tank\n"), nil
		case "nas-zfs-create-encrypted-dataset":
			if stdin != &payload || len(args) != 0 {
				t.Fatal("encrypted dataset helper requires the original stdin payload")
			}
			return nil, nil
		default:
			t.Fatalf("unexpected command %s %v", name, args)
			return nil, nil
		}
	}
	res, err := applyPlan(plan{Encrypted: true}, settings{"tank", "tank/nas", "/tank"}, &payload, fakeHost{run, nil})
	if err != nil || res.CreatedPool || !res.CreatedDataset || calls != 3 {
		t.Fatalf("unexpected encrypted dataset result: %+v, %v, %d calls", res, err, calls)
	}
}
