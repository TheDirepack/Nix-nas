package storageplanrule

// Losses is how many disks of a group can fail before its data is gone.
//
// @ requires disks >= 0
// @ ensures res >= 0
// @ ensures layout == "mirror" && disks > 0 ==> res == disks - 1
// @ ensures res == lossesSpec(layout, disks)
// @ decreases
func Losses(layout string, disks int) (res int) {
	switch layout {
	case "mirror":
		if disks > 0 {
			return disks - 1
		}
	case "raidz1", "raid1", "raid10":
		return 1
	case "raidz2", "raid1c3":
		return 2
	case "raidz3", "raid1c4":
		return 3
	}
	return 0
}

/*@
ghost
requires disks >= 0
decreases
pure func lossesSpec(layout string, disks int) int {
	return layout == "mirror" ? (disks > 0 ? disks - 1 : 0) :
		layout == "raidz1" || layout == "raid1" || layout == "raid10" ? 1 :
		layout == "raidz2" || layout == "raid1c3" ? 2 :
		layout == "raidz3" || layout == "raid1c4" ? 3 : 0
}
@*/

// Group is one group of disks of a pool, as it is now.
type Group struct {
	// Layout is a known ZFS or Btrfs pool layout. A group of another kind has
	// none, and cannot be changed.
	Layout string
	Disks  int
	// Healthy is true while every disk of the group works.
	Healthy bool
	// Needed is the size in sectors below which a disk does not fit.
	Needed int
}

// AllowReplacement decides whether a disk can take the place of one in the
// group. busy is a pool that still copies data to another new disk.
//
// @ ensures res == PoolAllowed ==> (backend == ZFS || backend == Btrfs) && !busy && group.Layout != ""
// @ ensures res == PoolAllowed ==> disk.Zones == Conventional && disk.Sectors >= group.Needed
// @ decreases
func AllowReplacement(backend Backend, busy bool, group Group, disk Disk) (res PoolVerdict) {
	if verdict := AllowDisk(backend, disk.Zones); verdict != PoolAllowed {
		return verdict
	}
	switch {
	case group.Layout == "":
		return LayoutRefused
	case busy:
		return PoolBusy
	case disk.Sectors < group.Needed:
		return DiskTooSmall
	}
	return PoolAllowed
}

// Widened is the layout of a group with one more disk: a single disk becomes a
// mirror.
//
// @ requires group.Disks > 0
// @ ensures res == (group.Layout == "single" ? "mirror" : group.Layout)
// @ ensures lossesSpec(res, group.Disks+1) >= lossesSpec(group.Layout, group.Disks)
// @ decreases
func Widened(group Group) (res string) {
	if group.Layout == "single" {
		return "mirror"
	}
	return group.Layout
}

// AllowWider decides whether a group can get one more disk. A mirror then holds
// one more copy; a RAIDZ or Btrfs group gets more space, and must be healthy.
//
// @ ensures res == PoolAllowed ==> (backend == ZFS || backend == Btrfs) && !busy && group.Disks > 0
// @ ensures res == PoolAllowed ==> disk.Zones == Conventional && disk.Sectors >= group.Needed
// @ ensures res == PoolAllowed ==> group.Healthy || group.Layout == "single" || group.Layout == "mirror"
// @ decreases
func AllowWider(backend Backend, busy bool, group Group, disk Disk) (res PoolVerdict) {
	if verdict := AllowReplacement(backend, busy, group, disk); verdict != PoolAllowed {
		return verdict
	}
	if group.Disks <= 0 {
		return LayoutRefused
	}
	if !group.Healthy && group.Layout != "mirror" && group.Layout != "single" {
		return GroupDegraded
	}
	return PoolAllowed
}

// AllowGroup decides whether a pool can get another group of disks. losses is
// how many disks may fail now in the weakest group. All data is lost with any
// group, so the new one must survive as many. at names the disk that a refusal
// is about.
//
// @ preserves forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> acc(&disks[i], 1/8)
// @ ensures res == PoolAllowed ==> backend == ZFS && !busy && len(disks) > 0
// @ ensures res == PoolAllowed ==> lossesSpec(layout, len(disks)) >= losses
// @ ensures res == PoolAllowed ==> forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> disks[i].Zones == Conventional
// @ ensures res == DiskHostManaged || res == DiskZonesUnknown || res == SizesDiffer ==> 0 <= at && at < len(disks)
// @ decreases
func AllowGroup(backend Backend, busy bool, losses int, layout string, disks []Disk) (res PoolVerdict, at int) {
	can, known := CapabilitiesOf(backend)
	if !known {
		return BackendUnknown, 0
	}
	// Two single disks would be two groups; backends without AddGroup refuse.
	if !can.AddGroup || layout == "stripe" {
		return LayoutRefused, 0
	}
	res, at = AllowPool(backend, layout, disks)
	switch {
	case res != PoolAllowed:
		return res, at
	case busy:
		return PoolBusy, 0
	case Losses(layout, len(disks)) < losses:
		return WeakerThanPool, 0
	}
	return PoolAllowed, 0
}

// Usable is the space that a group offers for data, in the unit of least, which
// is its smallest disk.
//
// @ requires disks > 0 && least >= 0
// @ ensures res >= 0
// @ decreases
func Usable(layout string, disks, least int) (res int) {
	switch LayoutRedundancy(layout) {
	case Mirror:
		return least
	case Parity:
		if lost := Losses(layout, disks); disks > lost {
			return (disks - lost) * least
		}
		return 0
	case NoRedundancy:
	}
	return disks * least
}
