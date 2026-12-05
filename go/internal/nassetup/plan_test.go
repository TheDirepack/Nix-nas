package nassetup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

// reviewedDisk installs a fake sysfs block device and answers Stat for path.
func reviewedDisk(t *testing.T, s *Setup, root, path string, major, minor uint32, diskSeq, size string) {
	t.Helper()
	sysDisk := filepath.Join(root, "sys/devices", "disk-"+diskSeq)
	mustOK(t, os.MkdirAll(sysDisk, 0o755))
	number := deviceNumber(major, minor)
	link := filepath.Join(s.Cfg.SysBlockRoot, majorMinor(number))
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

	confirmed, digest, err := s.requireConfirmedPlan(config, planDigestFor(t, config, s))
	mustOK(t, err)
	if confirmed.Storage.Devices[0].DiskSeq != "41" || confirmed.Storage.Devices[0].Size != "2048" {
		t.Fatalf("the plan did not record the reviewed identity: %+v", confirmed.Storage.Devices)
	}

	// The same /dev path now names a different physical disk. The confirmation
	// digest must change so a stale submission is refused.
	reviewedDisk(t, s, root, "/dev/vdb", 8, 16, "99", "4096")
	if _, _, err := s.requireConfirmedPlan(config, digest); err == nil {
		t.Fatal("a replacement disk accepted the confirmed plan digest")
	}
	current, replacement, err := s.requireConfirmedPlan(config, planDigestFor(t, config, s))
	mustOK(t, err)
	if replacement.Equal(digest) {
		t.Fatal("replacement identity produced the old digest")
	}
	snapshot := []map[string]string{{"path": "/dev/vdb", "majorMinor": "8:16", "sysPath": current.Storage.Devices[0].SysPath,
		"diskSeq": "41", "start": "", "size": "2048"}}
	if storageSnapshotMatches(current.Storage.Devices, snapshot) {
		t.Fatal("a stale snapshot matched the replacement review")
	}
	snapshot[0]["diskSeq"], snapshot[0]["size"] = "99", "4096"
	if !storageSnapshotMatches(current.Storage.Devices, snapshot) {
		t.Fatal("the current snapshot did not match the reviewed identity")
	}
}

func planDigestFor(t *testing.T, config *setupconfig.Config, s *Setup) PlanDigest {
	t.Helper()
	digest, err := s.setupPlanDigest(config)
	mustOK(t, err)
	return digest
}

func TestStorageSnapshotRejectsDifferentDeviceSetsAndFields(t *testing.T) {
	device := canonicalDevice{Path: "/dev/a", MajorMinor: "8:0", SysPath: "/sys/devices/a", DiskSeq: "7", Start: "", Size: "8"}
	base := map[string]string{"path": "/dev/a", "majorMinor": "8:0", "sysPath": "/sys/devices/a", "diskSeq": "7", "start": "", "size": "8"}
	if !storageSnapshotMatches([]canonicalDevice{device}, []map[string]string{base}) {
		t.Fatal("identical identity did not match")
	}
	for name, mutate := range map[string]func(map[string]string){
		"path":       func(item map[string]string) { item["path"] = "/dev/b" },
		"majorMinor": func(item map[string]string) { item["majorMinor"] = "8:1" },
		"sysPath":    func(item map[string]string) { item["sysPath"] = "/sys/devices/b" },
		"diskSeq":    func(item map[string]string) { item["diskSeq"] = "8" },
		"start":      func(item map[string]string) { item["start"] = "2048" },
		"size":       func(item map[string]string) { item["size"] = "16" },
	} {
		item := map[string]string{}
		for key, value := range base {
			item[key] = value
		}
		mutate(item)
		if storageSnapshotMatches([]canonicalDevice{device}, []map[string]string{item}) {
			t.Errorf("%s change matched the reviewed identity", name)
		}
	}
	if storageSnapshotMatches([]canonicalDevice{device}, nil) {
		t.Error("an empty snapshot matched a reviewed disk")
	}
}
