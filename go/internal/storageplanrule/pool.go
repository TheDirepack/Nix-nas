package storageplanrule

import "github.com/TheDirepack/Nix-nas/go/internal/setuprule"

// Backend is what stores the data of a pool; the operator chooses it in setup.
type Backend string

// Supported storage backends.
const (
	ZFS   Backend = "zfs"
	Btrfs Backend = "btrfs"
)

// Zones is how a disk accepts writes.
type Zones string

// A host-aware disk accepts random writes, so it counts as conventional. A
// drive-managed one hides its zones: the kernel reports it as conventional.
const (
	Conventional Zones = "conventional"
	HostManaged  Zones = "host-managed"
	ZonesUnknown Zones = "unknown"
)

// Redundancy is what keeps the data when a disk fails.
type Redundancy string

// Redundancies of a pool layout.
const (
	NoRedundancy Redundancy = "none"
	Mirror       Redundancy = "mirror"
	Parity       Redundancy = "parity"
)

// Capabilities is what a backend can do. A mechanism that it lacks is empty.
type Capabilities struct {
	// HostManaged is true when it can write to host-managed SMR disks.
	HostManaged bool `json:"hostManaged"`
	// MixedSizes is true when a redundant pool may have disks of any size.
	MixedSizes  bool   `json:"mixedSizes"`
	Checksums   string `json:"checksums"`
	Encryption  string `json:"encryption"`
	Snapshots   string `json:"snapshots"`
	Scrub       string `json:"scrub"`
	Replication string `json:"replication"`
	// Pool disk operations that the backend supports.
	ReplaceDisk bool `json:"replaceDisk"`
	WidenGroup  bool `json:"widenGroup"`
	AddGroup    bool `json:"addGroup"`
	GrowGroup   bool `json:"growGroup"`
}

/*@
ghost
decreases
pure func MountFilesystemSpec(backend Backend) string {
	return backend == ZFS ? "zfs" : backend == Btrfs ? "btrfs" : ""
}
@*/

// MountFilesystem is the kernel file system type that a backend mounts, or
// empty for an unknown backend.
//
// @ ensures res == MountFilesystemSpec(backend)
// @ decreases
func MountFilesystem(backend Backend) (res string) {
	switch backend {
	case ZFS:
		return "zfs"
	case Btrfs:
		return "btrfs"
	}
	return ""
}

// CapabilitiesOf describes a backend; an unknown one can do nothing.
//
// @ ensures known == (backend == ZFS || backend == Btrfs)
// @ ensures known ==> !res.HostManaged && res.Encryption != "" && res.Snapshots != "" && res.Scrub != "" && res.Replication != ""
// @ ensures known ==> res.ReplaceDisk && res.WidenGroup && res.GrowGroup
// @ ensures backend == ZFS ==> !res.MixedSizes && res.AddGroup
// @ ensures backend == Btrfs ==> res.MixedSizes && !res.AddGroup
// @ ensures !known ==> res == Capabilities{}
// @ decreases
func CapabilitiesOf(backend Backend) (res Capabilities, known bool) {
	switch backend {
	case ZFS:
		return Capabilities{
			Checksums: "zfs", Encryption: "zfs-native", Snapshots: "zfs-snapshot",
			Scrub: "zfs-scrub", Replication: "zfs-send",
			ReplaceDisk: true, WidenGroup: true, AddGroup: true, GrowGroup: true,
		}, true
	case Btrfs:
		return Capabilities{
			MixedSizes: true,
			Checksums:  "btrfs", Encryption: "luks2", Snapshots: "btrfs-snapshot",
			Scrub: "btrfs-scrub", Replication: "btrfs-send",
			ReplaceDisk: true, WidenGroup: true, AddGroup: false, GrowGroup: true,
		}, true
	}
	return Capabilities{}, false
}

// ParseZones reads the kernel's queue/zoned attribute.
//
// @ ensures (res == HostManaged) == (attribute == "host-managed")
// @ ensures (res == Conventional) == (attribute == "none" || attribute == "host-aware")
// @ ensures res == HostManaged || res == Conventional || res == ZonesUnknown
// @ decreases
func ParseZones(attribute string) (res Zones) {
	switch attribute {
	case "none", "host-aware":
		return Conventional
	case "host-managed":
		return HostManaged
	}
	return ZonesUnknown
}

// LayoutRedundancy is the redundancy of a pool layout.
//
// @ ensures (res == Mirror) == (topology == "mirror" || topology == "raid1" || topology == "raid1c3" || topology == "raid1c4" || topology == "raid10")
// @ ensures (res == Parity) == (topology == "raidz1" || topology == "raidz2" || topology == "raidz3")
// @ ensures res == Mirror || res == Parity || res == NoRedundancy
// @ decreases
func LayoutRedundancy(topology string) (res Redundancy) {
	switch topology {
	case "mirror", "raid1", "raid1c3", "raid1c4", "raid10":
		return Mirror
	case "raidz1", "raidz2", "raidz3":
		return Parity
	}
	return NoRedundancy
}

// SpareDisks is how many of the disks of a new pool may fail without a loss.
// The others hold the data.
//
// @ requires count >= 0
// @ ensures 0 <= res && (count > 0 ==> res < count)
// @ ensures topology == "mirror" && count > 0 ==> res == count - 1
// @ ensures topology == "single" || topology == "stripe" || topology == "raid0" ==> res == 0
// @ decreases
func SpareDisks(topology string, count int) (res int) {
	switch topology {
	case "mirror":
		res = count - 1
	case "raidz1", "raid1", "raid10":
		res = 1
	case "raidz2", "raid1c3":
		res = 2
	case "raidz3", "raid1c4":
		res = 3
	}
	if res < 0 || res >= count {
		return 0
	}
	return res
}

// PoolVerdict is why a combination cannot work.
type PoolVerdict int

// Verdicts, in the order AllowPool checks them.
const (
	PoolAllowed PoolVerdict = iota
	BackendUnknown
	LayoutRefused
	LayoutUnsafe
	DiskHostManaged
	DiskZonesUnknown
	SizesDiffer
	// The verdicts below are about an existing pool.
	PoolBusy
	DiskTooSmall
	GroupDegraded
	WeakerThanPool
)

// BackendLayout checks whether the backend accepts the layout name.
// Btrfs RAID5 and RAID6 are refused as unsafe.
//
// @ ensures (res == BackendUnknown) == (backend != ZFS && backend != Btrfs)
// @ ensures (res == LayoutUnsafe) == (backend == Btrfs && (topology == "raid5" || topology == "raid6"))
// @ ensures res == PoolAllowed || res == BackendUnknown || res == LayoutRefused || res == LayoutUnsafe
// @ ensures res == PoolAllowed && backend == ZFS ==> topology == "single" || topology == "stripe" || topology == "mirror" || topology == "raidz1" || topology == "raidz2" || topology == "raidz3"
// @ ensures res == PoolAllowed && backend == Btrfs ==> topology == "single" || topology == "raid0" || topology == "raid1" || topology == "raid1c3" || topology == "raid1c4" || topology == "raid10"
// @ ensures res < PoolBusy
// @ decreases
func BackendLayout(backend Backend, topology string) (res PoolVerdict) {
	switch backend {
	case ZFS:
		switch topology {
		case "single", "stripe", "mirror", "raidz1", "raidz2", "raidz3":
			return PoolAllowed
		}
		return LayoutRefused
	case Btrfs:
		switch topology {
		case "raid5", "raid6":
			return LayoutUnsafe
		case "single", "raid0", "raid1", "raid1c3", "raid1c4", "raid10":
			return PoolAllowed
		}
		return LayoutRefused
	}
	return BackendUnknown
}

// AllowEncryption reports whether the choice of the operator can be carried
// out.
//
// @ ensures res == (!wanted || backend == ZFS || backend == Btrfs)
// @ decreases
func AllowEncryption(backend Backend, wanted bool) (res bool) {
	can, _ := CapabilitiesOf(backend)
	return !wanted || can.Encryption != ""
}

// AllowDisk decides whether one disk can hold data of the backend.
//
// @ ensures (res == PoolAllowed) == ((backend == ZFS || backend == Btrfs) && zones == Conventional)
// @ ensures (res == DiskHostManaged) == ((backend == ZFS || backend == Btrfs) && zones == HostManaged)
// @ ensures res != LayoutRefused && res != LayoutUnsafe && res != SizesDiffer && res < PoolBusy
// @ decreases
func AllowDisk(backend Backend, zones Zones) (res PoolVerdict) {
	can, known := CapabilitiesOf(backend)
	switch {
	case !known:
		return BackendUnknown
	case zones == HostManaged && !can.HostManaged:
		return DiskHostManaged
	case zones != HostManaged && zones != Conventional:
		return DiskZonesUnknown
	}
	return PoolAllowed
}

// Disk is what the kernel says about a disk for a new pool.
type Disk struct {
	Zones Zones
	// Sectors counts units of 512 bytes.
	Sectors int
}

// SizeTolerance is the difference in sectors that zpool create accepts between
// the disks of one mirror or RAIDZ group: 16 MiB.
const SizeTolerance = 32768

// AllowPool decides whether a new pool of this layout can work on these disks.
// at names the disk that a refusal is about.
//
// @ preserves forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> acc(&disks[i], 1/8)
// @ ensures res == PoolAllowed ==> (backend == ZFS || backend == Btrfs) && len(disks) > 0 && (topology == "single" ==> len(disks) == 1)
// @ ensures res == PoolAllowed && backend == Btrfs ==> topology != "raid5" && topology != "raid6"
// @ ensures res == PoolAllowed ==> forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> disks[i].Zones == Conventional
// @ ensures res == PoolAllowed && backend == ZFS && (topology == "mirror" || topology == "raidz1" || topology == "raidz2" || topology == "raidz3") ==> forall i, j int :: { &disks[i], &disks[j] } 0 <= i && i < len(disks) && 0 <= j && j < len(disks) ==> disks[i].Sectors - disks[j].Sectors <= SizeTolerance
// @ ensures (res == LayoutUnsafe) == (backend == Btrfs && (topology == "raid5" || topology == "raid6"))
// @ ensures res == DiskHostManaged || res == DiskZonesUnknown || res == SizesDiffer ==> 0 <= at && at < len(disks)
// @ ensures res == DiskHostManaged ==> disks[at].Zones == HostManaged
// @ ensures res < PoolBusy
// @ decreases
func AllowPool(backend Backend, topology string, disks []Disk) (res PoolVerdict, at int) {
	can, known := CapabilitiesOf(backend)
	if !known {
		return BackendUnknown, 0
	}
	if verdict := BackendLayout(backend, topology); verdict != PoolAllowed {
		return verdict, 0
	}
	if setuprule.PoolShape(true, true, topology, len(disks)) != setuprule.ShapeOK {
		return LayoutRefused, 0
	}
	anySize := can.MixedSizes || LayoutRedundancy(topology) == NoRedundancy
	least, most := disks[0].Sectors, disks[0].Sectors
	// @ invariant forall j int :: { &disks[j] } 0 <= j && j < len(disks) ==> acc(&disks[j], 1/8)
	// @ invariant 0 <= i && i <= len(disks)
	// @ invariant forall j int :: { &disks[j] } 0 <= j && j < i ==> disks[j].Zones == Conventional
	// @ invariant forall j int :: { &disks[j] } 0 <= j && j < i ==> least <= disks[j].Sectors && disks[j].Sectors <= most
	// @ invariant !anySize ==> most - least <= SizeTolerance
	// @ decreases len(disks) - i
	for i := 0; i < len(disks); i++ {
		disk := disks[i]
		if verdict := AllowDisk(backend, disk.Zones); verdict != PoolAllowed {
			return verdict, i
		}
		if disk.Sectors < least {
			least = disk.Sectors
		}
		if disk.Sectors > most {
			most = disk.Sectors
		}
		if !anySize && most-least > SizeTolerance {
			return SizesDiffer, i
		}
	}
	return PoolAllowed, 0
}
