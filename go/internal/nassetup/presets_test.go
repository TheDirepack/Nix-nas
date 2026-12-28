package nassetup

import (
	"fmt"
	"slices"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

func presetDevice(name string, size uint64) storage.Device {
	return storage.Device{StablePath: name, Type: "disk", Available: true, Size: &size}
}

func TestPresetsFitTheEmptyDisks(t *testing.T) {
	const tb = 1_000_000_000_000
	many := func(count int) (devices []storage.Device) {
		for i := range count {
			// Disks of one kind differ by a few sectors.
			devices = append(devices, presetDevice(fmt.Sprint("d", i), 4*tb+uint64(i)*512))
		}
		return devices
	}
	busy, refused, used, partition := presetDevice("busy", 4*tb), presetDevice("smr", 4*tb), presetDevice("used", 4*tb), presetDevice("part", 4*tb)
	busy.Available, refused.Refusal, used.Contents, partition.Type = false, "it is a host-managed SMR disk", []string{"ext4"}, "part"

	for name, test := range map[string]struct {
		devices []storage.Device
		want    []string
	}{
		"none":     {nil, nil},
		"unusable": {[]storage.Device{busy, refused, used, partition, {Type: "disk", Available: true}}, nil},
		"one":      {many(1), []string{"single [d0] 4 0"}},
		"two":      {many(2), []string{"mirror [d0 d1] 4 1", "stripe [d0 d1] 8 0"}},
		"three":    {many(3), []string{"raidz1 [d0 d1 d2] 8 1", "stripe [d0 d1 d2] 12 0"}},
		"four":     {many(4), []string{"raidz1 [d0 d1 d2 d3] 12 1", "raidz2 [d0 d1 d2 d3] 8 2", "stripe [d0 d1 d2 d3] 16 0"}},
		"five": {many(5), []string{
			"raidz2 [d0 d1 d2 d3 d4] 12 2", "raidz1 [d0 d1 d2 d3 d4] 16 1", "raidz3 [d0 d1 d2 d3 d4] 8 3", "stripe [d0 d1 d2 d3 d4] 20 0",
		}},
		"sizes":    {[]storage.Device{presetDevice("a", 1*tb), presetDevice("b", 8*tb), presetDevice("c", 1*tb), presetDevice("d", 1*tb)}, []string{"single [b] 8 0"}},
		"majority": {append(many(3), presetDevice("big", 10*tb)), []string{"raidz1 [d0 d1 d2] 8 1", "stripe [d0 d1 d2] 12 0"}},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, preset := range storagePresets(storageplanrule.ZFS, test.devices) {
				got = append(got, fmt.Sprintf("%s %v %d %d", preset.Topology, preset.Devices, preset.Size/tb, preset.Spare))
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("got %q, want %q", got, test.want)
			}
		})
	}
	if presets := storagePresets("unknown", many(3)); len(presets) != 0 {
		t.Fatalf("an unknown file system gets presets: %v", presets)
	}
}

func TestBtrfsPresetsHandleMixedSizesAndExcludeAdvancedLayouts(t *testing.T) {
	const tb = 1_000_000_000_000
	mixed := []storage.Device{
		presetDevice("small", 2*tb),
		presetDevice("mid", 4*tb),
		presetDevice("big", 6*tb),
	}
	presets := storagePresets(storageplanrule.Btrfs, mixed)
	var got []string
	for _, preset := range presets {
		got = append(got, fmt.Sprintf("%s:%s %v %d %d mixed=%v", preset.Backend, preset.Topology, preset.Devices, preset.Size/tb, preset.Spare, preset.Mixed))
	}
	want := []string{
		"btrfs:raid1 [small mid big] 6 1 mixed=true",
		"btrfs:raid1c3 [small mid big] 2 2 mixed=true",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	combined := allStoragePresets(storageplanrule.ZFS, mixed)
	if len(combined) == 0 || combined[0].Backend != storageplanrule.Btrfs || combined[0].Topology != "raid1" || !combined[0].Mixed {
		t.Fatalf("expected mixed-size btrfs raid1 to lead combined presets, got %+v", combined)
	}
	same := []storage.Device{presetDevice("a", 4*tb), presetDevice("b", 4*tb)}
	uniform := allStoragePresets(storageplanrule.ZFS, same)
	if len(uniform) < 3 || uniform[0].Backend != storageplanrule.ZFS || uniform[0].Topology != "mirror" {
		t.Fatalf("expected ZFS mirror first for uniform disks, got %+v", uniform)
	}
	preferBtrfs := allStoragePresets(storageplanrule.Btrfs, same)
	if len(preferBtrfs) == 0 || preferBtrfs[0].Backend != storageplanrule.Btrfs || preferBtrfs[0].Topology != "raid1" {
		t.Fatalf("expected Btrfs raid1 first when btrfs is preferred, got %+v", preferBtrfs)
	}
}

func TestChooseStorageAcceptsBtrfsAndBackendCiphers(t *testing.T) {
	s, _, _ := newTestSetup(t)
	if err := s.chooseStorage(storageChoice{Backend: storageplanrule.Btrfs}); err != nil {
		t.Fatalf("choose btrfs: %v", err)
	}
	if s.Cfg.StorageBackend != storageplanrule.Btrfs || s.Cfg.Algorithm != "aes-xts-plain64" {
		t.Fatalf("got backend=%q cipher=%q", s.Cfg.StorageBackend, s.Cfg.Algorithm)
	}
	if err := s.chooseStorage(storageChoice{Algorithm: "aes-256-gcm"}); err == nil {
		t.Fatal("expected ZFS cipher to be refused for Btrfs")
	}
	if err := s.chooseStorage(storageChoice{Backend: storageplanrule.ZFS}); err != nil {
		t.Fatalf("switch back to zfs: %v", err)
	}
	if s.Cfg.StorageBackend != storageplanrule.ZFS || s.Cfg.Algorithm != "aes-256-gcm" {
		t.Fatalf("got backend=%q cipher=%q", s.Cfg.StorageBackend, s.Cfg.Algorithm)
	}
}
