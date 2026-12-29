package diskcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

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
		if err := Verify(storageplanrule.ZFS, []device{{Path: path}}); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
	if err := Verify(storageplanrule.ZFS, nil); err != nil {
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
		got, _, zones, err := observe("/dev/x", unix.Mkdev(major, minor))
		if err != nil {
			t.Fatal(err)
		}
		_, statErr := os.Stat(filepath.Join(dir, "partition"))
		if got.Path != "/dev/x" || got.MajorMinor != entry.Name() || got.SysPath != dir || got.DiskSeq == "" || got.Size == "" ||
			(got.Start != "") != (statErr == nil) {
			t.Errorf("identity of %s: %+v", entry.Name(), got)
		}
		if zones == storageplanrule.ZonesUnknown {
			t.Errorf("the zone model of %s is unknown", entry.Name())
		}
	}
}
