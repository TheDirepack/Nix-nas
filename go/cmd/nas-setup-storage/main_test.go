package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// fakeHost records commands; check stands in for the device recheck.
type fakeHost struct {
	command func(stdin *secret.Payload, name string, args ...string) ([]byte, error)
	check   func([]device) error
}

func (h fakeHost) run(stdin *secret.Payload, name string, args ...string) ([]byte, error) {
	return h.command(stdin, name, args...)
}

func (h fakeHost) signatures() ([]byte, error) { return h.command(nil, "blkid", "-o", "export") }

func (h fakeHost) verify(disks []device) error { return h.check(disks) }

func (h fakeHost) wipe(disks []device, index int) error {
	_, err := h.command(nil, "wipefs", "--all", "--", disks[index].Path)
	return err
}

func (h fakeHost) create(options []string, disks []device) error {
	_, err := h.command(nil, "zpool", createArgs(options, disks)...)
	return err
}

func (h fakeHost) luksFormat(stdin *secret.Payload, options []string, disks []device, index int) error {
	args := append(append([]string(nil), options...), disks[index].Path)
	_, err := h.command(stdin, "cryptsetup", args...)
	return err
}

func (h fakeHost) openLUKS(stdin *secret.Payload, disk, mapper string) (string, error) {
	_, err := h.command(stdin, "cryptsetup", "open", "--type", "luks2", "--key-file", "-", "--keyfile-size", "64", "--", disk, mapper)
	return "/dev/mapper/" + mapper, err
}

func (h fakeHost) createPlainDataset(encrypted bool, dataset, root string) error {
	if encrypted {
		return errPlain
	}
	_, err := h.command(nil, "zfs", "create", "-p", "-o", "encryption=off", "-o", "atime=off", "-o", "xattr=sa",
		"-o", "acltype=posixacl", "-o", "mountpoint="+root, dataset)
	return err
}

func (h fakeHost) mkfsBtrfs(encrypted bool, options []string, targets []string) error {
	args := append(append([]string(nil), options...), targets...)
	_, err := h.command(nil, "mkfs.btrfs", args...)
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
		if err := p.validate(storageplanrule.ZFS); err == nil {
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
	res, err := applyPlan(p, settings{Pool: "tank", Dataset: "tank/nas", Root: "/tank"}, nil, fakeHost{run, func([]device) error {
		calls = append(calls, "verify")
		return nil
	}})
	want := []string{
		"zpool list -H -o name", "verify", "wipefs --all -- /dev/a", "verify",
		"zpool create -o ashift=13 -O compression=zstd -O atime=off -O xattr=sa -O acltype=posixacl -O mountpoint=none -m none tank /dev/a",
		"zpool set autotrim=on tank", "zfs list -H -o name -r tank", "zfs create -p -o encryption=off -o atime=off -o xattr=sa -o acltype=posixacl -o mountpoint=/tank tank/nas",
		"zfs mount tank/nas", "nas-storage mount-check",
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
		_, err := applyPlan(plan{Encrypted: tc.selected}, settings{Pool: "tank", Dataset: "tank/nas", Root: "/tank"}, nil, fakeHost{run, nil})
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
		if err := execute(planInput(t, input), settings{Pool: "tank", Dataset: "tank/nas", Root: "/tank"}); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
}

func TestValidateRefusesUnsafeDevices(t *testing.T) {
	good := device{Path: "/dev/a", MajorMinor: "8:0", SysPath: "/sys/devices/pci/a", DiskSeq: "1", Size: "100"}
	accepts := func(disk device) bool {
		return plan{Topology: "single", Ashift: 12, Devices: []device{disk}}.validate(storageplanrule.ZFS) == nil
	}
	loop := good
	loop.SysPath = "/sys/devices/virtual/block/loop0"
	if !accepts(good) || !accepts(loop) {
		t.Fatal("refused a usable device")
	}
	for name, change := range map[string]func(*device){
		"mapping":      func(d *device) { d.SysPath = "/sys/devices/virtual/block/dm-0" },
		"optical":      func(d *device) { d.MajorMinor = "11:0" },
		"floppy":       func(d *device) { d.MajorMinor = "2:0" },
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

func TestNewSettings(t *testing.T) {
	if got, err := newSettings("tank", "tank/nas", "/tank"); err != nil || got != (settings{Pool: "tank", Dataset: "tank/nas", Root: "/tank", Backend: storageplanrule.ZFS}) {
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
		case "nas-storage":
			if stdin != &payload || len(args) != 1 || args[0] != "create-volume" {
				t.Fatal("encrypted dataset helper requires the original stdin payload")
			}
			return nil, nil
		default:
			t.Fatalf("unexpected command %s %v", name, args)
			return nil, nil
		}
	}
	res, err := applyPlan(plan{Encrypted: true}, settings{Pool: "tank", Dataset: "tank/nas", Root: "/tank"}, &payload, fakeHost{run, nil})
	if err != nil || res.CreatedPool || !res.CreatedDataset || calls != 3 {
		t.Fatalf("unexpected encrypted dataset result: %+v, %v, %d calls", res, err, calls)
	}
}

func TestBtrfsPlainAndEncryptedCreation(t *testing.T) {
	first := device{Path: "/dev/vdb", MajorMinor: "254:16", SysPath: "/sys/devices/pci/vdb", DiskSeq: "1", Size: "2048"}
	second := device{Path: "/dev/vdc", MajorMinor: "254:32", SysPath: "/sys/devices/pci/vdc", DiskSeq: "2", Size: "4096"}

	t.Run("raid5 refused", func(t *testing.T) {
		p := plan{Devices: []device{first, second, first}, Topology: "raid5", Ashift: 12}
		if err := p.validate(storageplanrule.Btrfs); err == nil {
			t.Fatal("expected raid5 to be refused for Btrfs")
		}
	})

	t.Run("plain raid1", func(t *testing.T) {
		p := plan{Devices: []device{first, second}, Topology: "raid1", Ashift: 12, WipeDevices: true}
		var calls []string
		run := func(stdin *secret.Payload, name string, args ...string) ([]byte, error) {
			if stdin != nil {
				t.Fatalf("plain Btrfs passed secret stdin to %s", name)
			}
			calls = append(calls, name+" "+strings.Join(args, " "))
			if name == "mktemp" {
				return []byte("/run/nas-btrfs-setup.abc\n"), nil
			}
			return nil, nil
		}
		cfg := settings{Pool: "tank", Dataset: "tank/nas", Root: "/tank", Backend: storageplanrule.Btrfs}
		res, err := applyPlan(p, cfg, nil, fakeHost{run, func([]device) error {
			calls = append(calls, "verify")
			return nil
		}})
		if err != nil || !res.CreatedPool || !res.CreatedDataset {
			t.Fatalf("plain btrfs failed: %+v, %v", res, err)
		}
		joined := strings.Join(calls, "\n")
		for _, want := range []string{
			"mkfs.btrfs -f -L tank -d raid1 -m raid1 -- /dev/vdb /dev/vdc",
			"btrfs subvolume create /run/nas-btrfs-setup.abc/nas",
			"install -d -m 0755 -- /run/nas-btrfs-setup.abc/nas",
			"btrfs subvolume create /run/nas-btrfs-setup.abc/nas/.snapshots",
			"install -d -m 0755 -- /run/nas-btrfs-setup.abc/nas/.snapshots",
			"mount -t btrfs -o rw,noatime,compress=zstd,space_cache=v2,subvol=nas -- /dev/vdb /tank",
			"nas-storage mount-check",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing %q in:\n%s", want, joined)
			}
		}
	})

	t.Run("encrypted raid1 with LUKS2", func(t *testing.T) {
		keyHex := strings.Repeat("ab", 32)
		pw := secret.FromBytes([]byte("database-password"))
		defer pw.Destroy()
		pwPayload := secret.Lines(pw)
		defer pwPayload.Destroy()
		p := plan{Devices: []device{first, second}, Topology: "raid1", Ashift: 12, WipeDevices: true, Encrypted: true}
		var calls []string
		run := func(stdin *secret.Payload, name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			if strings.Contains(line, keyHex) || strings.Contains(line, "database-password") {
				t.Fatalf("secret leaked into argv: %s", line)
			}
			calls = append(calls, line)
			switch name {
			case "nas-secrets":
				if stdin != &pwPayload {
					t.Fatal("nas-secrets did not receive KeePass password payload")
				}
				return []byte(keyHex), nil
			case "cryptsetup":
				if args[0] == "luksFormat" || args[0] == "open" {
					if stdin == nil {
						t.Fatalf("cryptsetup %s missing key payload on stdin", args[0])
					}
				}
				if args[0] == "luksUUID" {
					if args[len(args)-1] == "/dev/vdb" {
						return []byte("11111111-1111-1111-1111-111111111111\n"), nil
					}
					return []byte("22222222-2222-2222-2222-222222222222\n"), nil
				}
			case "mktemp":
				return []byte("/run/nas-btrfs-setup.enc\n"), nil
			}
			return nil, nil
		}
		cfg := settings{Pool: "tank", Dataset: "tank/nas", Root: "/tank", Backend: storageplanrule.Btrfs, Cipher: "aes-xts-plain64"}
		res, err := applyPlan(p, cfg, &pwPayload, fakeHost{run, func([]device) error {
			calls = append(calls, "verify")
			return nil
		}})
		if err != nil || !res.CreatedPool || !res.CreatedDataset {
			t.Fatalf("encrypted btrfs failed: %+v, %v", res, err)
		}
		joined := strings.Join(calls, "\n")
		for _, want := range []string{
			"cryptsetup luksFormat --batch-mode --type luks2 --cipher aes-xts-plain64 --key-size 512 --hash sha256 --pbkdf argon2id --label tank --subsystem nas-btrfs --key-file - --keyfile-size 64 -- /dev/vdb",
			"cryptsetup open --type luks2 --key-file - --keyfile-size 64 -- /dev/vdb nas-tank-11111111-1111-1111-1111-111111111111",
			"nas-storage backup-luks-headers",
			"mkfs.btrfs -f -L tank -d raid1 -m raid1 -- /dev/mapper/nas-tank-11111111-1111-1111-1111-111111111111 /dev/mapper/nas-tank-22222222-2222-2222-2222-222222222222",
			"cryptsetup close -- nas-tank-11111111-1111-1111-1111-111111111111",
			"cryptsetup close -- nas-tank-22222222-2222-2222-2222-222222222222",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing %q in:\n%s", want, joined)
			}
		}
	})
}

func TestCommandPreservesReusableStdinPayload(t *testing.T) {
	key := secret.FromBytes([]byte("fixture-key"))
	defer key.Destroy()
	payload := secret.Exact(key)
	defer payload.Destroy()

	for range 2 {
		output, err := command(&payload, "cat", nil)
		if err != nil {
			t.Fatal(err)
		}
		if string(output) != "fixture-key" {
			t.Fatal("child did not receive the complete payload")
		}
	}
}

func TestOnlyExitStatusTwoOfBlkidMeansThatNoDiskHasAPool(t *testing.T) {
	const found = "echo DEVNAME=/dev/vdb; echo TYPE=btrfs; echo LABEL=tank; "
	for name, test := range map[string]struct {
		script           string
		present, refused bool
	}{
		"a pool":                {found + "exit 0", true, false},
		"nothing on the disks":  {"exit 2", false, false},
		"wrong use":             {"exit 4", false, true},
		"an ambiguous probe":    {"exit 8", false, true},
		"a pool before a fault": {found + "exit 1", false, true},
		"no program":            {"", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			bin := t.TempDir()
			if test.script != "" {
				if err := os.WriteFile(filepath.Join(bin, "blkid"), []byte("#!/bin/sh\n"+test.script+"\n"), 0o700); err != nil { // #nosec G306 -- a program of the test
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", bin)
			present, err := btrfsPoolPresent("tank", osHost{})
			if present != test.present || (err != nil) != test.refused {
				t.Fatalf("present=%v, %v", present, err)
			}
		})
	}
}

func TestAFailedBlkidErasesNothing(t *testing.T) {
	disk := device{Path: "/dev/vdb", MajorMinor: "254:16", SysPath: "/sys/devices/pci/vdb", DiskSeq: "1", Size: "2048"}
	p := plan{Devices: []device{disk}, Topology: "single", Ashift: 12, WipeDevices: true}
	cfg := settings{Pool: "tank", Dataset: "tank/nas", Root: "/tank", Backend: storageplanrule.Btrfs}
	fault := errors.New("input/output error")
	result, err := applyPlan(p, cfg, nil, fakeHost{func(_ *secret.Payload, name string, args ...string) ([]byte, error) {
		if name != "blkid" {
			t.Errorf("%s %v ran", name, args)
		}
		return nil, fault
	}, func([]device) error { return nil }})
	if !errors.Is(err, fault) || result.CreatedPool {
		t.Fatalf("%+v, %v", result, err)
	}
}

func TestTheHostRefusesPlainStorageAfterTheChoiceOfEncryption(t *testing.T) {
	// A program of this name would record the call.
	bin := t.TempDir()
	for _, name := range []string{"zfs", "mkfs.btrfs"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\ntouch "+bin+"/called\n"), 0o700); err != nil { // #nosec G306 -- a program of the test
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	h := osHost{}
	if err := h.createPlainDataset(true, "tank/nas", "/tank"); !errors.Is(err, errPlain) {
		t.Errorf("a plain dataset: %v", err)
	}
	if err := h.mkfsBtrfs(true, nil, []string{"/dev/mapper/nas-tank-1", "/dev/sdb"}); !errors.Is(err, errPlain) {
		t.Errorf("a disk without LUKS2: %v", err)
	}
	if _, err := os.Stat(filepath.Join(bin, "called")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a program ran")
	}
}
