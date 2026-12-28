package storageplanrule

import "testing"

func TestCapabilitiesOfBackends(t *testing.T) {
	wantZFS := Capabilities{
		Checksums: "zfs", Encryption: "zfs-native", Snapshots: "zfs-snapshot",
		Scrub: "zfs-scrub", Replication: "zfs-send",
		ReplaceDisk: true, WidenGroup: true, AddGroup: true, GrowGroup: true,
	}
	if got, known := CapabilitiesOf(ZFS); !known || got != wantZFS {
		t.Fatalf("ZFS: %+v, %v", got, known)
	}
	wantBtrfs := Capabilities{
		MixedSizes: true,
		Checksums:  "btrfs", Encryption: "luks2", Snapshots: "btrfs-snapshot",
		Scrub: "btrfs-scrub", Replication: "btrfs-send",
		ReplaceDisk: true, WidenGroup: true, AddGroup: false, GrowGroup: true,
	}
	if got, known := CapabilitiesOf(Btrfs); !known || got != wantBtrfs {
		t.Fatalf("Btrfs: %+v, %v", got, known)
	}
	if !AllowEncryption(ZFS, true) || !AllowEncryption(Btrfs, true) || AllowEncryption("ext4", true) || !AllowEncryption("ext4", false) {
		t.Fatal("encryption does not follow the backend")
	}
	if MountFilesystem(ZFS) != "zfs" || MountFilesystem(Btrfs) != "btrfs" || MountFilesystem("ext4") != "" {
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
		{"zfs single", ZFS, "single", []Disk{usable}, PoolAllowed, 0},
		{"zfs mirror", ZFS, "mirror", []Disk{usable, almost}, PoolAllowed, 0},
		{"zfs host-aware", ZFS, "mirror", []Disk{usable, aware}, PoolAllowed, 0},
		{"zfs stripe of any size", ZFS, "stripe", []Disk{usable, larger}, PoolAllowed, 0},
		{"zfs mirror of different sizes", ZFS, "mirror", []Disk{usable, larger}, SizesDiffer, 1},
		{"zfs sizes that drift apart", ZFS, "raidz1", []Disk{usable, almost, below}, SizesDiffer, 2},
		{"zfs host-managed", ZFS, "raidz1", []Disk{usable, shingled, usable}, DiskHostManaged, 1},
		{"zfs unreadable zones", ZFS, "single", []Disk{unread}, DiskZonesUnknown, 0},
		{"zfs too few disks", ZFS, "raidz2", []Disk{usable, usable}, LayoutRefused, 0},
		{"zfs no disks", ZFS, "single", nil, LayoutRefused, 0},
		{"zfs rejects btrfs layout", ZFS, "raid1", []Disk{usable, usable}, LayoutRefused, 0},
		{"btrfs single", Btrfs, "single", []Disk{usable}, PoolAllowed, 0},
		{"btrfs raid1 mixed sizes", Btrfs, "raid1", []Disk{usable, larger, below}, PoolAllowed, 0},
		{"btrfs raid1c3 mixed sizes", Btrfs, "raid1c3", []Disk{usable, larger, below}, PoolAllowed, 0},
		{"btrfs raid1c4 mixed sizes", Btrfs, "raid1c4", []Disk{usable, larger, below, usable}, PoolAllowed, 0},
		{"btrfs raid0", Btrfs, "raid0", []Disk{usable, larger}, PoolAllowed, 0},
		{"btrfs raid10", Btrfs, "raid10", []Disk{usable, larger, usable, larger}, PoolAllowed, 0},
		{"btrfs raid5 refused as unsafe", Btrfs, "raid5", []Disk{usable, usable, usable}, LayoutUnsafe, 0},
		{"btrfs raid6 refused as unsafe", Btrfs, "raid6", []Disk{usable, usable, usable, usable}, LayoutUnsafe, 0},
		{"btrfs host-managed refused", Btrfs, "raid1", []Disk{usable, shingled}, DiskHostManaged, 1},
		{"btrfs unreadable zones", Btrfs, "raid1", []Disk{usable, unread}, DiskZonesUnknown, 1},
		{"btrfs rejects zfs layout", Btrfs, "raidz1", []Disk{usable, usable, usable}, LayoutRefused, 0},
		{"btrfs too few disks for raid1c3", Btrfs, "raid1c3", []Disk{usable, usable}, LayoutRefused, 0},
		{"unknown backend", "ext4", "mirror", []Disk{usable, usable}, BackendUnknown, 0},
	} {
		if got, at := AllowPool(tc.backend, tc.topology, tc.disks); got != tc.want || at != tc.at {
			t.Errorf("%s: %v at %d, want %v at %d", tc.name, got, at, tc.want, tc.at)
		}
	}
	if AllowDisk("ext4", Conventional) != BackendUnknown {
		t.Error("an unknown backend accepted a disk")
	}
	if AllowDisk(Btrfs, HostManaged) != DiskHostManaged {
		t.Error("btrfs must refuse host-managed SMR")
	}
	if v, _ := AllowGroup(Btrfs, false, 1, "raid1", []Disk{usable, usable}); v != LayoutRefused {
		t.Errorf("btrfs AllowGroup = %v, want LayoutRefused", v)
	}
	if v, _ := AllowGroup("ext4", false, 0, "mirror", []Disk{usable, usable}); v != BackendUnknown {
		t.Errorf("unknown AllowGroup = %v, want BackendUnknown", v)
	}
}

func TestBtrfsMetadataProfile(t *testing.T) {
	for _, tc := range []struct {
		data  string
		disks int
		want  string
	}{
		{"single", 1, "dup"},
		{"single", 2, "raid1"},
		{"single", 0, ""},
		{"raid0", 2, "raid1"},
		{"raid0", 1, ""},
		{"raid1", 2, "raid1"},
		{"raid1", 3, "raid1"},
		{"raid1c3", 3, "raid1c3"},
		{"raid1c3", 2, ""},
		{"raid1c4", 4, "raid1c4"},
		{"raid1c4", 3, ""},
		{"raid10", 4, "raid1"},
		{"raid5", 3, ""},
		{"raid6", 4, ""},
		{"mirror", 2, ""},
	} {
		if got := BtrfsMetadataProfile(tc.data, tc.disks); got != tc.want {
			t.Errorf("BtrfsMetadataProfile(%q, %d) = %q, want %q", tc.data, tc.disks, got, tc.want)
		}
	}
}

func TestBtrfsUsable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile string
		sizes   []int
		want    int
	}{
		{"single", "single", []int{4}, 4},
		{"single two disks refused", "single", []int{4, 4}, 0},
		{"negative size", "raid1", []int{-1, 4}, 0},
		{"raid1 equal 2", "raid1", []int{4, 4}, 4},
		{"raid1 equal 3", "raid1", []int{4, 4, 4}, 6},
		{"raid1 mixed balanced", "raid1", []int{2, 4, 6}, 6},
		{"raid1 mixed capped", "raid1", []int{2, 2, 10}, 4},
		{"raid1 mixed 2 disks", "raid1", []int{2, 8}, 2},
		{"raid1c3 equal 3", "raid1c3", []int{6, 6, 6}, 6},
		{"raid1c3 mixed capped twice", "raid1c3", []int{1, 2, 10, 10}, 3},
		{"raid1c3 mixed capped once", "raid1c3", []int{4, 4, 6, 10}, 7},
		{"raid1c4 equal 4", "raid1c4", []int{8, 8, 8, 8}, 8},
		{"raid1c4 too few", "raid1c4", []int{8, 8, 8}, 0},
		{"raid0 equal 2", "raid0", []int{4, 4}, 8},
		{"raid0 mixed capped", "raid0", []int{2, 10}, 4},
		{"raid0 mixed 3", "raid0", []int{2, 4, 10}, 12},
		{"raid10 equal 4", "raid10", []int{4, 4, 4, 4}, 8},
		{"raid10 mixed capped", "raid10", []int{2, 4, 4, 10}, 4},
		{"raid5 refused", "raid5", []int{4, 4, 4}, 0},
		{"raid6 refused", "raid6", []int{4, 4, 4, 4}, 0},
	} {
		if got := BtrfsUsable(tc.profile, tc.sizes); got != tc.want {
			t.Errorf("%s: BtrfsUsable(%q, %v) = %d, want %d", tc.name, tc.profile, tc.sizes, got, tc.want)
		}
	}
}

func TestBtrfsDegradedMount(t *testing.T) {
	for _, tc := range []struct {
		name           string
		data, meta     string
		total, present int
		want           MountMode
	}{
		{"single normal", "single", "dup", 1, 1, MountNormal},
		{"single missing", "single", "dup", 1, 0, MountRefuse},
		{"raid1 2/2 normal", "raid1", "raid1", 2, 2, MountNormal},
		{"raid1 1/2 degraded ro", "raid1", "raid1", 2, 1, MountDegradedRO},
		{"raid1 2/3 degraded rw", "raid1", "raid1", 3, 2, MountDegradedRW},
		{"raid1 1/3 refuse", "raid1", "raid1", 3, 1, MountRefuse},
		{"raid1c3 2/3 degraded ro", "raid1c3", "raid1c3", 3, 2, MountDegradedRO},
		{"raid1c3 3/4 degraded rw", "raid1c3", "raid1c3", 4, 3, MountDegradedRW},
		{"raid1c3 2/4 degraded ro", "raid1c3", "raid1c3", 4, 2, MountDegradedRO},
		{"raid1c3 1/4 refuse", "raid1c3", "raid1c3", 4, 1, MountRefuse},
		{"raid1c4 3/4 degraded ro", "raid1c4", "raid1c4", 4, 3, MountDegradedRO},
		{"raid1c4 4/5 degraded rw", "raid1c4", "raid1c4", 5, 4, MountDegradedRW},
		{"raid10 3/4 degraded ro", "raid10", "raid1", 4, 3, MountDegradedRO},
		{"raid10 4/5 degraded rw", "raid10", "raid1", 5, 4, MountDegradedRW},
		{"raid0 1/2 refuse", "raid0", "raid1", 2, 1, MountRefuse},
		{"raid5 refuse", "raid5", "raid1", 3, 3, MountRefuse},
		{"raid6 refuse", "raid6", "raid1", 4, 4, MountRefuse},
		{"present > total refuse", "raid1", "raid1", 2, 3, MountRefuse},
		{"total < min refuse", "raid1", "raid1", 1, 1, MountRefuse},
		{"meta stricter than data", "raid1", "raid1c3", 3, 2, MountDegradedRO},
		{"meta loss stricter", "raid1c3", "raid1", 4, 2, MountRefuse},
	} {
		if got := BtrfsDegradedMount(tc.data, tc.meta, tc.total, tc.present); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
