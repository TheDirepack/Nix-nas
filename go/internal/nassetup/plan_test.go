package nassetup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/diskid"
	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"

	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// reviewedDisk installs a fake sysfs block device and answers Stat for path.
func reviewedDisk(t *testing.T, s *Setup, root, path string, major, minor uint32, diskSeq, size string) {
	t.Helper()
	sysDisk := filepath.Join(root, "sys/devices", "disk-"+diskSeq)
	mustOK(t, os.MkdirAll(sysDisk, 0o755))
	number := deviceNumber(major, minor)
	link := filepath.Join(s.Cfg.SysBlockRoot, diskid.Number(number))
	_ = os.Remove(link)
	mustOK(t, os.Symlink(sysDisk, link))
	mustOK(t, os.WriteFile(filepath.Join(sysDisk, "diskseq"), []byte(diskSeq+"\n"), 0o644))
	mustOK(t, os.WriteFile(filepath.Join(sysDisk, "size"), []byte(size+"\n"), 0o644))
	s.Stat = func(candidate string) (FileStat, error) {
		if candidate != path {
			return FileStat{}, os.ErrNotExist
		}
		return FileStat{IsBlock: true, Rdev: number}, nil
	}
}

func TestReviewedStorageIdentityIsBoundToThePlanDigest(t *testing.T) {
	s, _, root := newTestSetup(t)
	mustOK(t, os.MkdirAll(s.Cfg.SysBlockRoot, 0o755))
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
	args := FirstRunArgs{ConfirmStorageDevice: []string{"/dev/vdb"}, AllowDestructiveStorage: true}
	if _, err := s.approveStorage(current.Storage.Devices, storageCheck{observed: firststartrule.Observe(confirmed.Storage.Devices)}, true, args, false); err == nil {
		t.Fatal("a stale snapshot matched the replacement review")
	}
	approved, err := s.approveStorage(current.Storage.Devices, storageCheck{observed: firststartrule.Observe(current.Storage.Devices)}, true, args, false)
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
