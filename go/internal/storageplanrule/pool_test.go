package storageplanrule

import "testing"

func TestCapabilitiesOfZFS(t *testing.T) {
	want := Capabilities{
		Checksums: "zfs", Encryption: "zfs-native", Snapshots: "zfs-snapshot",
		Scrub: "zfs-scrub", Replication: "zfs-send",
		ReplaceDisk: true, WidenGroup: true, AddGroup: true, GrowGroup: true,
	}
	if got, known := CapabilitiesOf(ZFS); !known || got != want {
		t.Fatalf("%+v, %v", got, known)
	}
	if !AllowEncryption(ZFS, true) || AllowEncryption("btrfs", true) || !AllowEncryption("btrfs", false) {
		t.Fatal("encryption does not follow the backend")
	}
	if MountFilesystem(ZFS) != "zfs" || MountFilesystem("btrfs") != "" {
		t.Fatal("mount filesystem does not follow the backend")
	}
}

func TestAllowPool(t *testing.T) {
	const tb = 1 << 31
	usable := Disk{Conventional, 4 * tb}
	larger, almost := Disk{Conventional, 8 * tb}, Disk{Conventional, 4*tb + SizeTolerance}
	below := Disk{Conventional, 4*tb - 1}
	shingled := Disk{ParseZones("host-managed"), 4 * tb}
	unread := Disk{ParseZones(""), 4 * tb}
	aware := Disk{ParseZones("host-aware"), 4 * tb}
	for _, tc := range []struct {
		name     string
		backend  Backend
		topology string
		disks    []Disk
		want     PoolVerdict
		at       int
	}{
		{"single", ZFS, "single", []Disk{usable}, PoolAllowed, 0},
		{"mirror", ZFS, "mirror", []Disk{usable, almost}, PoolAllowed, 0},
		{"host-aware", ZFS, "mirror", []Disk{usable, aware}, PoolAllowed, 0},
		{"stripe of any size", ZFS, "stripe", []Disk{usable, larger}, PoolAllowed, 0},
		{"mirror of different sizes", ZFS, "mirror", []Disk{usable, larger}, SizesDiffer, 1},
		{"sizes that drift apart", ZFS, "raidz1", []Disk{usable, almost, below}, SizesDiffer, 2},
		{"host-managed", ZFS, "raidz1", []Disk{usable, shingled, usable}, DiskHostManaged, 1},
		{"unreadable zones", ZFS, "single", []Disk{unread}, DiskZonesUnknown, 0},
		{"too few disks", ZFS, "raidz2", []Disk{usable, usable}, LayoutRefused, 0},
		{"no disks", ZFS, "single", nil, LayoutRefused, 0},
		{"unknown backend", "btrfs", "mirror", []Disk{usable, usable}, BackendUnknown, 0},
	} {
		if got, at := AllowPool(tc.backend, tc.topology, tc.disks); got != tc.want || at != tc.at {
			t.Errorf("%s: %v at %d, want %v at %d", tc.name, got, at, tc.want, tc.at)
		}
	}
	if AllowDisk("btrfs", Conventional) != BackendUnknown {
		t.Error("an unknown backend accepted a disk")
	}
}
