package nassetup

import (
	"fmt"
	"slices"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/storage"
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
			for _, preset := range storagePresets("zfs", test.devices) {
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
