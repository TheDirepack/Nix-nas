package nassetup

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

func blockStat(rdev uint64) func(string) (FileStat, error) {
	return func(string) (FileStat, error) { return FileStat{IsBlock: true, Rdev: rdev}, nil }
}

func deviceNumber(major, minor uint32) uint64 { return unix.Mkdev(major, minor) }

// storageHost answers the pool probes, lsblk and /proc/swaps.
func storageHost(poolPresent bool, inventory map[string]any, swaps string) func([]string, RunOpts, string) (Completed, error) {
	return func(argv []string, _ RunOpts, _ string) (Completed, error) {
		switch {
		case argv[0] == "zpool" || argv[0] == "zfs":
			if poolPresent {
				return Completed{}, nil
			}
			return Completed{ReturnCode: 1}, nil
		case hasInfix(argv, "lsblk"):
			encoded, _ := json.Marshal(inventory)
			return Completed{Stdout: string(encoded)}, nil
		case hasInfix(argv, "cat"):
			return Completed{Stdout: "Filename Type Size Used Priority\n" + swaps}, nil
		}
		return Completed{}, nil
	}
}

func hasInfix(argv []string, word string) bool {
	for _, item := range argv {
		if item == word {
			return true
		}
	}
	return false
}

func TestInUseStorageIsRejectedBeforeAnyDestructiveCommand(t *testing.T) {
	cases := []struct {
		name   string
		mounts []any
		swaps  string
	}{
		{"root mount", []any{"/"}, ""},
		{"boot mount", []any{"/boot"}, ""},
		{"swap", []any{nil}, "/dev/sda1 partition 10 0 -2\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			inventory := map[string]any{"blockdevices": []any{map[string]any{
				"path": "/dev/sda", "maj:min": "8:0", "type": "disk", "mountpoints": []any{nil},
				"children": []any{map[string]any{"path": "/dev/sda1", "maj:min": "8:1", "type": "part", "mountpoints": tc.mounts}},
			}}}
			runner.handler = storageHost(false, inventory, tc.swaps)
			s.Stat = func(path string) (FileStat, error) {
				if path == "/dev/sda1" {
					return FileStat{IsBlock: true, Rdev: deviceNumber(8, 1)}, nil
				}
				return FileStat{IsBlock: true, Rdev: deviceNumber(8, 0)}, nil
			}
			_, err := s.validateStorageRequest(setupconfig.Storage{CreatePool: true, Devices: []string{"/dev/sda"}, WipeDevices: true},
				[]string{"/dev/sda"}, true)
			mustErr(t, err, "in use")
			for _, call := range runner.calls {
				if strings.Contains(call.line(), "nas-setup-storage") {
					t.Fatalf("destructive command ran: %s", call.line())
				}
			}
		})
	}
}

func TestUninspectableStorageFailsClosed(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if argv[0] == "zpool" {
			return Completed{ReturnCode: 1}, nil
		}
		return Completed{Stdout: "{}"}, nil
	}
	s.Stat = blockStat(deviceNumber(8, 0))
	_, err := s.validateStorageRequest(setupconfig.Storage{CreatePool: true, Devices: []string{"/dev/sda"}}, []string{"/dev/sda"}, true)
	mustErr(t, err, "inventory")
}

func TestValidateStorageRequestPreconditions(t *testing.T) {
	storage := setupconfig.Storage{CreatePool: true, Devices: []string{"/dev/a"}}
	s, runner, _ := newTestSetup(t)
	s.Stat = func(string) (FileStat, error) {
		t.Fatal("an existing pool must not inspect devices")
		return FileStat{}, nil
	}
	check, err := s.validateStorageRequest(storage, nil, false)
	mustOK(t, err)
	if !check.poolPresent {
		t.Fatal("an existing pool must be reported")
	}
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) { return Completed{ReturnCode: 1}, nil }
	_, err = s.validateStorageRequest(setupconfig.Storage{}, nil, false)
	mustErr(t, err, "does not exist")
	_, err = s.validateStorageRequest(storage, nil, true)
	mustErr(t, err, "confirm-storage-device")
	_, err = s.validateStorageRequest(storage, []string{"/dev/a", "/dev/a"}, true)
	mustErr(t, err, "confirm-storage-device")
	_, err = s.validateStorageRequest(storage, []string{"/dev/a"}, false)
	mustErr(t, err, "allow-destructive")
}

func TestValidateStorageRequestDeviceChecks(t *testing.T) {
	absent := func(string) (FileStat, error) { return FileStat{}, &os.PathError{Op: "stat", Err: unix.ENOENT} }
	cases := []struct {
		name    string
		devices []string
		stat    func(string) (FileStat, error)
		want    string
	}{
		{"missing", []string{"/dev/a"}, absent, "do not exist"},
		{"regular file", []string{"/dev/a"}, func(string) (FileStat, error) { return FileStat{Rdev: 1}, nil }, "not block devices"},
		{"same device", []string{"/dev/a", "/dev/b"}, blockStat(7), "same block device"},
		{"stat failure", []string{"/dev/a"}, func(string) (FileStat, error) { return FileStat{}, os.ErrPermission }, "Unable to inspect"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			runner.handler = func([]string, RunOpts, string) (Completed, error) { return Completed{ReturnCode: 1}, nil }
			s.Stat = tc.stat
			_, err := s.validateStorageRequest(setupconfig.Storage{CreatePool: true, Devices: tc.devices}, tc.devices, true)
			mustErr(t, err, tc.want)
		})
	}
}

func TestPoolCreationPassesTheValidatedDiskSnapshotToAHostUnit(t *testing.T) {
	s, runner, root := newTestSetup(t)
	device := "/dev/disk/by-id/confirmed"
	number := deviceNumber(8, 16)
	disk := sysDisk(t, s, root, number, "11", "2048")
	s.Stat = blockStat(number)
	inventory := map[string]any{"blockdevices": []any{map[string]any{
		"path": device, "maj:min": "8:16", "type": "disk", "mountpoints": []any{nil}, "ro": false,
	}}}
	runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if hasInfix(argv, "nas-setup-storage") {
			return Completed{Stdout: `{"createdPool":true,"createdDataset":false}`}, nil
		}
		return storageHost(false, inventory, "")(argv, opts, input)
	}
	storage := setupconfig.Storage{CreatePool: true, Devices: []string{device}, Topology: "single", Ashift: 12}
	captured, err := s.validateStorageRequest(storage, []string{device}, true)
	mustOK(t, err)
	reviewed, err := s.canonicalStorageDevices(storage.Devices)
	mustOK(t, err)
	approved, err := s.approveStorage(reviewed, captured, true, FirstStartArgs{ConfirmStorageDevice: []string{device}, AllowDestructiveStorage: true}, false)
	mustOK(t, err)
	result, err := s.setupStorage(storage, keepassPassword(t, "unused password text"), false, approved)
	mustOK(t, err)
	call := runner.find("systemd-run", "--quiet")
	var mutation *recordedCall
	for i := range runner.calls {
		if strings.Contains(runner.calls[i].line(), StorageMutationUnit) {
			mutation = &runner.calls[i]
		}
	}
	if call == nil || mutation == nil {
		t.Fatalf("host unit missing: %v", runner.lines())
	}
	for _, want := range []string{"--wait", "--collect", "--property=PrivateDevices=no", "--property=DevicePolicy=auto",
		"--setenv=NAS_SETUP_ALLOW_ROOT=1", "--property=RuntimeMaxSec=900"} {
		if !hasInfix(mutation.argv, want) {
			t.Fatalf("%s missing from %v", want, mutation.argv)
		}
	}
	if mutation.argv[len(mutation.argv)-1] != "nas-setup-storage" || mutation.argv[len(mutation.argv)-2] != "--" {
		t.Fatalf("helper argv: %v", mutation.argv)
	}
	want := strings.Join([]string{"unencrypted", "create", "single", "12", "keep", "1",
		device, "8:16", disk, "11", "-", "2048", ""}, "\n")
	if mutation.input != want {
		t.Fatalf("plan %q, want %q", mutation.input, want)
	}
	if !result.CreatedPool || result.Encrypted {
		t.Fatalf("result %+v", result)
	}
}

func TestEncryptionPasswordFollowsPlanOnStdinOnly(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if hasInfix(argv, "nas-setup-storage") {
			return Completed{Stdout: `{"createdPool":false,"createdDataset":true}`}, nil
		}
		return Completed{}, nil
	}
	result, err := s.setupStorage(setupconfig.Storage{}, keepassPassword(t, "database-password"), true, setuprule.ApprovedDevices{})
	mustOK(t, err)
	var host *recordedCall
	for i := range runner.calls {
		if hasInfix(runner.calls[i].argv, "nas-setup-storage") {
			host = &runner.calls[i]
		}
	}
	if host.input != "encrypted\nexisting\ndatabase-password\n" {
		t.Fatalf("stdin %q", host.input)
	}
	if strings.Contains(strings.Join(host.argv, " "), "database-password") {
		t.Fatal("the password reached argv")
	}
	if !result.CreatedDataset || !result.Encrypted {
		t.Fatalf("%+v", result)
	}
}

func TestStorageHelperResultIsValidated(t *testing.T) {
	for _, stdout := range []string{"{", "[]", `{"createdPool":true}`, `{"createdPool":1,"createdDataset":false}`,
		`{"createdPool":true,"createdDataset":false,"extra":1}`} {
		s, runner, _ := newTestSetup(t)
		runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
			if hasInfix(argv, "nas-setup-storage") {
				return Completed{Stdout: stdout}, nil
			}
			return Completed{}, nil
		}
		_, err := s.setupStorage(setupconfig.Storage{}, keepassPassword(t, "unused password text"), false, setuprule.ApprovedDevices{})
		if err == nil {
			t.Fatalf("%q must be rejected", stdout)
		}
	}
}

func TestStorageRuntimeUnlocksOnlyWhenEncryptionWasSelected(t *testing.T) {
	for _, selected := range []bool{true, false} {
		s, runner, _ := newTestSetup(t)
		result, err := s.prepareStorageRuntime(keepassPassword(t, "database-password"), selected)
		mustOK(t, err)
		if !result.Mounted || !result.RuntimeDirectoriesPrepared {
			t.Fatalf("%v", result)
		}
		activate := runner.findLine("nas-secrets activate-setup-stdin")
		if (activate != nil) != selected {
			t.Fatalf("encrypted=%v activation=%v", selected, activate != nil)
		}
		if selected && activate.input != "database-password\n" {
			t.Fatalf("stdin %q", activate.input)
		}
		var storage, root []string
		for _, line := range runner.lines() {
			switch {
			case strings.Contains(line, "systemd-run") && strings.HasSuffix(line, "-- nas-storage mount-check"):
				storage = append(storage, "mount-check")
			case strings.Contains(line, "systemd-run") && strings.HasSuffix(line, "-- systemd-tmpfiles --create --graceful"):
				storage = append(storage, "tmpfiles")
			case strings.HasPrefix(line, "systemctl"):
				root = append(root, line)
			}
		}
		if strings.Join(storage, ",") != "mount-check,tmpfiles" {
			t.Fatalf("storage host order %v", storage)
		}
		want := []string{"systemctl restart nas-managed-services-seed.service"}
		if selected {
			want = []string{"systemctl start nas-storage-unlock.service", "systemctl restart nas-managed-services-seed.service"}
		}
		if strings.Join(root, ";") != strings.Join(want, ";") {
			t.Fatalf("root commands %v want %v", root, want)
		}
	}
}

func TestStorageReadinessFailsClosed(t *testing.T) {
	probe := func(pool, dataset bool, mountCode int) (*Setup, *fakeRunner) {
		s, runner, _ := newTestSetup(t)
		runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
			switch argv[0] {
			case "zpool":
				return Completed{ReturnCode: map[bool]int{true: 0, false: 1}[pool]}, nil
			case "zfs":
				return Completed{ReturnCode: map[bool]int{true: 0, false: 1}[dataset]}, nil
			}
			return Completed{ReturnCode: mountCode}, nil
		}
		return s, runner
	}
	for _, tc := range []struct {
		pool, dataset bool
		mount         int
		ready         bool
	}{{true, true, 0, true}, {true, true, 1, false}, {true, false, 0, false}, {false, false, 0, false}} {
		s, runner := probe(tc.pool, tc.dataset, tc.mount)
		if got := s.storageReady(); got != tc.ready {
			t.Fatalf("%+v: ready=%v", tc, got)
		}
		if tc.pool && tc.dataset {
			last := runner.calls[len(runner.calls)-1]
			if !strings.HasSuffix(last.line(), "nas-storage mount-check") || last.opts.Timeout != s.Cfg.CommandTimeout || !last.opts.NoCheck {
				t.Fatalf("mount check must be bounded: %+v", last)
			}
		}
	}
	s, runner := probe(true, true, 1)
	if s.storageReady() {
		t.Fatal("a failing mount check is not ready")
	}
	if last := runner.calls[len(runner.calls)-1]; hasInfix(last.argv, "--property=RuntimeMaxSec=900") || last.opts.Timeout != s.Cfg.CommandTimeout {
		t.Fatalf("unbounded probe: %+v", last)
	}
}

func TestManagedDatasetEncryptionProbeFailsClosed(t *testing.T) {
	cases := []struct {
		name    string
		dataset int
		get     Completed
		want    bool
	}{
		{"absent dataset", 1, Completed{}, false},
		{"unencrypted", 0, Completed{Stdout: "off\n"}, false},
		{"encrypted", 0, Completed{Stdout: "aes-256-gcm\n"}, true},
		{"failed query", 0, Completed{ReturnCode: 1, Stderr: "boom"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
				if argv[0] == "zfs" {
					return Completed{ReturnCode: tc.dataset}, nil
				}
				return tc.get, nil
			}
			if got := s.managedDatasetEncrypted(); got != tc.want {
				t.Fatalf("encrypted=%v want %v", got, tc.want)
			}
		})
	}
	s, runner, _ := newTestSetup(t)
	runner.handler = func([]string, RunOpts, string) (Completed, error) { return Completed{ReturnCode: 124}, nil }
	if !s.managedDatasetEncrypted() {
		t.Fatal("an unreachable ZFS tool counts as encrypted")
	}
}

func TestInventoryMarksBootDiskAndReadonlyMediaUnavailable(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	inventory := map[string]any{"blockdevices": []any{
		map[string]any{"path": "/dev/vda", "maj:min": "8:0", "type": "disk", "mountpoints": []any{nil}, "ro": false,
			"children": []any{map[string]any{"path": "/dev/vda1", "maj:min": "8:1", "type": "part", "mountpoints": []any{"/"}}}},
		map[string]any{"path": "/dev/vdb", "maj:min": "8:16", "type": "disk", "mountpoints": []any{nil}, "ro": false, "size": 8192},
		map[string]any{"path": "/dev/vdc", "maj:min": "8:32", "type": "disk", "mountpoints": []any{nil}, "ro": true},
	}}
	runner.handler = storageHost(false, inventory, "")
	devices, err := s.storageDeviceInventory()
	mustOK(t, err)
	available := map[string]bool{}
	for _, device := range devices {
		available[device.Path] = device.Available
	}
	if available["/dev/vda"] || !available["/dev/vdb"] || available["/dev/vdc"] {
		t.Fatalf("availability %v", available)
	}
}

func TestInventoryRejectsDescendantsOfInUseDevices(t *testing.T) {
	for name, properties := range map[string]map[string]any{
		"mounted":  {"mountpoints": []any{"/data"}},
		"readonly": {"ro": true},
		"mapper":   {"type": "crypt"},
	} {
		t.Run(name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			parent := map[string]any{
				"path": "/dev/vda", "maj:min": "8:0", "type": "disk", "mountpoints": []any{nil}, "ro": false,
				"children": []any{map[string]any{"path": "/dev/vda1", "maj:min": "8:1", "type": "part", "mountpoints": []any{nil}}},
			}
			for key, value := range properties {
				parent[key] = value
			}
			runner.handler = storageHost(false, map[string]any{"blockdevices": []any{parent}}, "")
			devices, err := s.storageDeviceInventory()
			mustOK(t, err)
			for _, device := range devices {
				if device.Available {
					t.Fatalf("%v must be unavailable", device.Path)
				}
			}
		})
	}
}

func TestSetupRejectsFloppyDisk(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	number := deviceNumber(2, 0)
	s.Stat = blockStat(number)
	runner.handler = storageHost(false, map[string]any{"blockdevices": []any{
		map[string]any{"path": "/dev/fd0", "maj:min": "2:0", "type": "disk", "mountpoints": []any{nil}, "size": 4096},
	}}, "")
	devices, err := s.storageDeviceInventory()
	mustOK(t, err)
	if len(devices) != 1 || devices[0].Available {
		t.Fatalf("expected an unavailable floppy disk, got %+v", devices)
	}
	if err := s.validateUnusedDevices(map[uint64]string{number: "/dev/fd0"}, []uint64{number}); err == nil {
		t.Fatal("expected setup to refuse the floppy disk")
	}
}

func TestInventoryRejectsMalformedLsblkOutput(t *testing.T) {
	good := map[string]any{"path": "/dev/vda", "maj:min": "8:0", "type": "disk", "mountpoints": []any{nil}}
	cases := map[string]map[string]any{
		"no devices":     {"blockdevices": []any{}},
		"bad identity":   {"blockdevices": []any{map[string]any{"path": "/dev/vda", "maj:min": "x", "type": "disk", "mountpoints": []any{}}}},
		"missing mounts": {"blockdevices": []any{map[string]any{"path": "/dev/vda", "maj:min": "8:0", "type": "disk"}}},
		"not an object":  {"blockdevices": []any{"/dev/vda"}},
		"missing type":   {"blockdevices": []any{map[string]any{"path": "/dev/vda", "maj:min": "8:0", "mountpoints": []any{}}}},
		"bad child":      {"blockdevices": []any{map[string]any{"path": "/dev/vda", "maj:min": "8:0", "type": "disk", "mountpoints": []any{}, "children": []any{3}}}},
	}
	_ = good
	for name, inventory := range cases {
		t.Run(name, func(t *testing.T) {
			s, runner, _ := newTestSetup(t)
			runner.handler = storageHost(false, inventory, "")
			_, err := s.storageDeviceInventory()
			mustErr(t, err, "Unable to validate storage device inventory")
		})
	}
	s, runner, _ := newTestSetup(t)
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		if hasInfix(argv, "lsblk") {
			return Completed{Stdout: `{"blockdevices":[{"path":"/dev/vda","maj:min":"8:0","type":"disk","mountpoints":[]}]}`}, nil
		}
		return Completed{Stdout: "no header\n"}, nil
	}
	_, err := s.storageDeviceInventory()
	mustErr(t, err, "swap header")
}

func TestTheRecordOfThePoolIsWrittenOnlyWhenItChanged(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	guid := "1"
	runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
		switch argv[0] {
		case "zpool":
			return Completed{Stdout: `{"pools":{"tank":{"vdevs":{"tank":{"vdevs":{"a":{"vdev_type":"disk","guid":` + guid + `,"path":"/dev/a"}}}}}}}`}, nil
		case "zfs":
			return Completed{Stdout: "off\n"}, nil
		case "lsblk":
			return Completed{Stdout: `{"blockdevices":[{"path":"/dev/a","maj:min":"8:0","type":"disk","mountpoints":[],"serial":"S1"}]}`}, nil
		}
		return Completed{Stdout: "Filename\n"}, nil
	}
	record := func() (string, os.FileInfo) {
		t.Helper()
		if code, _, stderr := runCLI(t, s, "", "record-storage"); code != 0 {
			t.Fatal(stderr)
		}
		raw, err := os.ReadFile(s.Cfg.StorageRecordPath)
		mustOK(t, err)
		info, err := os.Stat(s.Cfg.StorageRecordPath)
		mustOK(t, err)
		return string(raw), info
	}
	first, written := record()
	if !strings.Contains(first, `"serial":"S1"`) || written.Mode().Perm() != 0o644 {
		t.Fatalf("%s %v", first, written.Mode())
	}
	if again, same := record(); again != first || !os.SameFile(written, same) {
		t.Fatal("the same record was written again")
	}
	guid = "2"
	if changed, _ := record(); changed == first {
		t.Fatal("the new disk was not recorded")
	}
	mustOK(t, os.WriteFile(s.Cfg.StorageRecordPath, []byte("{"), 0o600))
	if repaired, _ := record(); !strings.Contains(repaired, `"id":"2"`) {
		t.Fatal(repaired)
	}
}
