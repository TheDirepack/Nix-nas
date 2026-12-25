package nassetup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"

	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// sysDisk installs a fake sysfs disk and returns its directory.
func sysDisk(t *testing.T, s *Setup, root string, number uint64, diskSeq, size string) string {
	t.Helper()
	disk := filepath.Join(root, "sys/devices", "disk-"+diskSeq)
	mustOK(t, os.MkdirAll(filepath.Join(disk, "queue"), 0o755))
	mustOK(t, os.MkdirAll(s.Cfg.SysBlockRoot, 0o755))
	link := filepath.Join(s.Cfg.SysBlockRoot, storage.FormatNumber(number))
	_ = os.Remove(link)
	mustOK(t, os.Symlink(disk, link))
	for name, value := range map[string]string{"diskseq": diskSeq, "size": size, "queue/zoned": "none"} {
		mustOK(t, os.WriteFile(filepath.Join(disk, name), []byte(value+"\n"), 0o644))
	}
	return disk
}

// reviewedDisk installs a fake disk and answers Stat for path.
func reviewedDisk(t *testing.T, s *Setup, root, path string, major, minor uint32, diskSeq, size string) {
	t.Helper()
	number := deviceNumber(major, minor)
	sysDisk(t, s, root, number, diskSeq, size)
	s.Stat = func(candidate string) (FileStat, error) {
		if candidate != path {
			return FileStat{}, os.ErrNotExist
		}
		return FileStat{IsBlock: true, Rdev: number}, nil
	}
}

func TestReviewedStorageIdentityIsBoundToThePlanDigest(t *testing.T) {
	s, _, root := newTestSetup(t)
	reviewedDisk(t, s, root, "/dev/vdb", 8, 16, "41", "2048")
	config, err := setupconfig.ParseConfig(`{"schemaVersion":2,"storage":{"createPool":true,"devices":["/dev/vdb"],"topology":"single","ashift":12}}`)
	mustOK(t, err)

	digest := planDigestFor(t, config, s)
	confirmed, err := s.requireConfirmedPlan(config, digest, true)
	mustOK(t, err)
	configuration, err := s.configurationDigest(config)
	mustOK(t, err)
	if confirmed.Storage.Devices[0].DiskSeq != "41" || confirmed.Storage.Devices[0].Size != "2048" {
		t.Fatalf("the plan did not record the reviewed identity: %+v", confirmed.Storage.Devices)
	}

	// The same /dev path now names a different physical disk. The confirmation
	// digest must change so a stale submission is refused.
	reviewedDisk(t, s, root, "/dev/vdb", 8, 16, "99", "4096")
	if _, err := s.requireConfirmedPlan(config, digest, true); err == nil {
		t.Fatal("a replacement disk accepted the confirmed plan digest")
	}
	current, err := s.requireConfirmedPlan(config, planDigestFor(t, config, s), true)
	mustOK(t, err)
	if after, _ := s.configurationDigest(config); !after.Equal(configuration) {
		t.Fatal("the recorded configuration must not depend on the disk behind the path")
	}
	args := FirstStartArgs{ConfirmStorageDevice: []string{"/dev/vdb"}, AllowDestructiveStorage: true}
	if _, err := s.approveStorage(current.Storage.Devices, storageCheck{observed: storageplanrule.Observe(confirmed.Storage.Devices)}, true, args, false); err == nil {
		t.Fatal("a stale snapshot matched the replacement review")
	}
	approved, err := s.approveStorage(current.Storage.Devices, storageCheck{observed: storageplanrule.Observe(current.Storage.Devices)}, true, args, false)
	mustOK(t, err)
	if len(approved.Devices()) != 1 || approved.Devices()[0].DiskSeq != "99" {
		t.Fatalf("approved %+v", approved.Devices())
	}
}

func planDigestFor(t *testing.T, config *setupconfig.Config, s *Setup) PlanDigest {
	t.Helper()
	_, digest, err := s.setupPlan(config, true)
	mustOK(t, err)
	return digest
}

// The pool can disappear between validation and the mutation. The helper then
// receives no devices and refuses, instead of setup capturing unreviewed disks.
func TestStorageNeverCapturesDisksAfterApproval(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	s.Stat = func(path string) (FileStat, error) {
		t.Fatalf("inspected %s after approval", path)
		return FileStat{}, nil
	}
	runner.handler = func(argv []string, _ RunOpts, input string) (Completed, error) {
		if hasInfix(argv, "nas-setup-storage") {
			if input != "unencrypted\nexisting\n" {
				t.Fatalf("plan %q", input)
			}
			return Completed{ReturnCode: 1, Stderr: "managed pool presence changed after validation"}, nil
		}
		return Completed{ReturnCode: 1}, nil
	}
	_, err := s.setupStorage(setupconfig.Storage{CreatePool: true, Devices: []string{"/dev/vdb"}, Topology: "single", Ashift: 12, WipeDevices: true},
		keepassPassword(t, "unused password text"), false, setuprule.ApprovedDevices{})
	mustErr(t, err, "presence changed")
}

// A combination that the backend cannot build is refused with its reason when
// the plan is written, when the page shows it and when the run rechecks it.
func TestUnusableDisksAreRefusedBeforeAPlanExists(t *testing.T) {
	first, second := deviceNumber(8, 16), deviceNumber(8, 32)
	for _, tc := range []struct{ name, zoned, size, topology, want string }{
		{"host-managed", "host-managed", "2048", "stripe", "/dev/b cannot be used for the pool: it is a host-managed SMR disk"},
		{"unknown zones", "future-model", "2048", "stripe", "/dev/b cannot be used for the pool: the kernel does not say"},
		{"smaller mirror disk", "none", "2048", "mirror", "/dev/b cannot be used for the pool: its size differs"},
		{"unreadable zones", "", "2048", "stripe", "zone model of /dev/b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, runner, path := planFixture(t)
			root := filepath.Dir(path)
			sysDisk(t, s, root, first, "1", "65536000")
			disk := sysDisk(t, s, root, second, "2", tc.size)
			zoned := filepath.Join(disk, "queue/zoned")
			mustOK(t, os.Remove(zoned))
			if tc.zoned != "" {
				mustOK(t, os.WriteFile(zoned, []byte(tc.zoned+"\n"), 0o644))
			}
			s.Stat = func(name string) (FileStat, error) {
				return FileStat{IsBlock: true, Rdev: map[string]uint64{"/dev/a": first, "/dev/b": second}[name]}, nil
			}
			runner.handler = storageHost(false, map[string]any{"blockdevices": []any{
				map[string]any{"path": "/dev/a", "maj:min": "8:16", "type": "disk", "mountpoints": []any{nil}},
				map[string]any{"path": "/dev/b", "maj:min": "8:32", "type": "disk", "mountpoints": []any{nil}},
			}}, "")
			storage := `{"createPool":true,"devices":["/dev/a","/dev/b"],"topology":"` + tc.topology + `","wipeDevices":true}`
			code, _, stderr := createPlan(t, s, path, `{"storage":`+storage+`}`)
			if code == 0 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("%d %s", code, stderr)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatalf("a refused plan was written: %v", err)
			}
			// The same plan from the installer reaches the page with the reason.
			mustOK(t, os.WriteFile(path, []byte(`{"schemaVersion":2,"storage":`+storage+`}`), 0o600))
			status, err := s.firstStartStatus(path)
			mustOK(t, err)
			if status.Status != "configuration-invalid" || !status.PlanReplaceable || !strings.Contains(status.Message, tc.want) {
				t.Fatalf("%+v", status)
			}
			options, err := s.storageDeviceInventory()
			mustOK(t, err)
			if options[0].Refusal != "" || (options[1].Refusal == "") != (tc.topology == "mirror") {
				t.Fatalf("%+v", options)
			}
		})
	}
}
