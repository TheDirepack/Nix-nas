package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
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
		"zpool set autotrim=on tank", "zfs list -H -o name -r tank", "zfs create -p -o mountpoint=/tank tank/nas",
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

func planInput(t *testing.T, input string) *lineio.Stdin {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plan")
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return lineio.NewStdin(file)
}

func TestReadPlan(t *testing.T) {
	const header = "unencrypted\ncreate\nmirror\n12\nwipe\n2\n"
	const disks = "/dev/a\n8:0\n/sys/devices/a\n12\n-\n100\n/dev/b1\n8:17\n/sys/devices/b/b1\n13\n64\n90\n"
	want := plan{Topology: "mirror", Ashift: 12, WipeDevices: true, Devices: []device{
		{Path: "/dev/a", MajorMinor: "8:0", SysPath: "/sys/devices/a", DiskSeq: "12", Size: "100"},
		{Path: "/dev/b1", MajorMinor: "8:17", SysPath: "/sys/devices/b/b1", DiskSeq: "13", Start: "64", Size: "90"},
	}}
	if got, err := readPlan(planInput(t, header+disks)); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("plan %+v, %v", got, err)
	}
	reader := planInput(t, "encrypted\nexisting\npassword\n")
	if got, err := readPlan(reader); err != nil || !reflect.DeepEqual(got, plan{Encrypted: true}) {
		t.Fatalf("plan %+v, %v", got, err)
	}
	if rest, err := reader.PlainLine(); err != nil || rest != "password" {
		t.Fatalf("the plan consumed the password line: %q, %v", rest, err)
	}
	for _, malformed := range []string{
		"", "{}\n", "encrypted\n", "encrypted\nadopt\n", "unencrypted\ncreate\n",
		strings.Replace(header, "12", "012", 1) + disks, strings.Replace(header, "12", "17", 1) + disks,
		strings.Replace(header, "wipe", "true", 1) + disks, strings.Replace(header, "\n2\n", "\n\n", 1) + disks,
		"unencrypted\ncreate\nmirror\n12\nwipe\n0\n", "unencrypted\ncreate\nmirror\n12\nwipe\n65\n" + disks,
		"unencrypted\ncreate\nmirror\n12\nwipe\n3\n" + disks, header + strings.TrimSuffix(disks, "\n"),
	} {
		if got, err := readPlan(planInput(t, malformed)); err == nil {
			t.Fatalf("accepted %q as %+v", malformed, got)
		}
	}
}

func TestExecuteRefusesTrailingInput(t *testing.T) {
	for _, input := range []string{"unencrypted\nexisting\nextra\n", "encrypted\nexisting\npassword\nextra\n", "encrypted\nexisting\n"} {
		if err := execute(planInput(t, input), settings{"tank", "tank/nas", "/tank"}); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
}

func TestValidateRefusesUnsafeDevices(t *testing.T) {
	good := device{Path: "/dev/a", MajorMinor: "8:0", SysPath: "/sys/devices/pci/a", DiskSeq: "1", Size: "100"}
	accepts := func(disk device) bool {
		return plan{Topology: "single", Ashift: 12, Devices: []device{disk}}.validate() == nil
	}
	loop := good
	loop.SysPath = "/sys/devices/virtual/block/loop0"
	if !accepts(good) || !accepts(loop) {
		t.Fatal("refused a usable device")
	}
	for name, change := range map[string]func(*device){
		"mapping":      func(d *device) { d.SysPath = "/sys/devices/virtual/block/dm-0" },
		"optical":      func(d *device) { d.MajorMinor = "11:0" },
		"outside dev":  func(d *device) { d.Path = "/tmp/a" },
		"parent path":  func(d *device) { d.Path = "/dev/../tmp/a" },
		"unclean path": func(d *device) { d.Path = "/dev//a" },
		"outside sys":  func(d *device) { d.SysPath = "/sys/block/a" },
		"no sequence":  func(d *device) { d.DiskSeq = "" },
	} {
		disk := good
		change(&disk)
		if accepts(disk) {
			t.Errorf("accepted %s: %+v", name, disk)
		}
	}
}

func TestTopologyMinimums(t *testing.T) {
	for topology, minimum := range map[string]int{"single": 1, "stripe": 2, "mirror": 2, "raidz1": 3, "raidz2": 4, "raidz3": 5, "draid": 0} {
		if got := minimumDevices(topology); got != minimum {
			t.Errorf("%s needs %d devices, want %d", topology, got, minimum)
		}
	}
}

func TestLinkedNodeStaysInDev(t *testing.T) {
	for _, tc := range []struct{ dir, target, want string }{
		{"/dev/disk/by-id", "../../sda", "/dev/sda"}, {"/dev", "sda", "/dev/sda"}, {"/dev/mapper", "../dm-0", "/dev/dm-0"},
		{"/dev/disk/by-id", "/tmp/sda", ""}, {"/dev/disk/by-id", "../../../tmp/sda", ""}, {"/dev/disk/by-id", "other", ""},
		{"/dev", "..", ""}, {"/dev", "../", ""}, {"/dev", "a/../../tmp/b", ""}, {"/dev", "", ""},
	} {
		node, err := linkedNode(syspath.MustAbs(tc.dir), tc.target)
		if (err == nil) != (tc.want != "") || node.String() != tc.want {
			t.Errorf("%s -> %s = %q, %v", tc.dir, tc.target, node, err)
		}
	}
}

func TestDeviceCheckRefusesOtherFiles(t *testing.T) {
	ordinary := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(ordinary, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{ordinary, "/dev/null", "/dev/fd/0", "/dev/missing", "relative", "/"} {
		if err := verifyDevices([]device{{Path: path}}); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
	if err := verifyDevices(nil); err != nil {
		t.Fatal(err)
	}
}

// TestObserveReadsTheKernelIdentity needs any block device in sysfs.
func TestObserveReadsTheKernelIdentity(t *testing.T) {
	entries, err := os.ReadDir("/sys/dev/block")
	if err != nil || len(entries) == 0 {
		t.Skip("no block devices")
	}
	for _, entry := range entries {
		var major, minor uint32
		if _, err := fmt.Sscanf(entry.Name(), "%d:%d", &major, &minor); err != nil {
			t.Fatal(err)
		}
		dir, err := filepath.EvalSymlinks(filepath.Join("/sys/dev/block", entry.Name()))
		if err != nil {
			continue
		}
		got, _, err := observe("/dev/x", unix.Mkdev(major, minor))
		if err != nil {
			t.Fatal(err)
		}
		_, statErr := os.Stat(filepath.Join(dir, "partition"))
		if got.Path != "/dev/x" || got.MajorMinor != entry.Name() || got.SysPath != dir || got.DiskSeq == "" || got.Size == "" ||
			(got.Start != "") != (statErr == nil) {
			t.Errorf("identity of %s: %+v", entry.Name(), got)
		}
	}
}

func TestNewSettings(t *testing.T) {
	if got, err := newSettings("tank", "tank/nas", "/tank"); err != nil || got != (settings{"tank", "tank/nas", "/tank"}) {
		t.Fatalf("%+v, %v", got, err)
	}
	for _, args := range [][3]string{
		{"-f", "-f/nas", "/tank"}, {"tank", "other/nas", "/tank"}, {"tank", "tank", "/tank"},
		{"tank", "tank/nas", "/"}, {"tank", "tank/nas", "tank"}, {"tank", "tank/nas", "/tank/../etc"},
	} {
		if _, err := newSettings(args[0], args[1], args[2]); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestRunUsage(t *testing.T) {
	if code := run([]string{"--help"}); code != 0 {
		t.Fatalf("--help exited %d", code)
	}
	if code := run([]string{"tank"}); code != 2 {
		t.Fatalf("bad usage exited %d", code)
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
