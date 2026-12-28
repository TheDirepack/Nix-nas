package setuprule

// Shape is why a pool layout is refused.
type Shape int

// Shapes, in the order PoolShape checks them.
const (
	ShapeOK Shape = iota
	ShapeUnknown
	ShapeUnrequested
	ShapeTooFew
	ShapeNotSingle
)

/*@
// minimumSpec is the least number of disks that gives each layout its
// redundancy, or 0 for an unknown layout.
ghost
decreases
pure func minimumSpec(topology string) int {
	return topology == "single" ? 1 :
		topology == "stripe" || topology == "mirror" || topology == "raid0" || topology == "raid1" ? 2 :
		topology == "raidz1" || topology == "raid1c3" ? 3 :
		topology == "raidz2" || topology == "raid1c4" || topology == "raid10" ? 4 :
		topology == "raidz3" ? 5 : 0
}
@*/

// MinimumDevices is the least number of disks of a layout, or 0 for an
// unknown one.
//
// @ ensures res == minimumSpec(topology)
// @ decreases
func MinimumDevices(topology string) (res int) {
	switch topology {
	case "single":
		return 1
	case "stripe", "mirror", "raid0", "raid1":
		return 2
	case "raidz1", "raid1c3":
		return 3
	case "raidz2", "raid1c4", "raid10":
		return 4
	case "raidz3":
		return 5
	}
	return 0
}

// PoolShape checks a requested pool layout. Disks and permission to wipe them
// are refused unless a pool is to be created.
//
// @ ensures res == ShapeOK ==> minimumSpec(topology) > 0
// @ ensures res == ShapeOK && !create ==> devices == 0 && !wipe
// @ ensures res == ShapeOK && create ==> devices >= minimumSpec(topology) && (topology == "single" ==> devices == 1)
// @ ensures (res == ShapeUnknown) == (minimumSpec(topology) == 0)
// @ decreases
func PoolShape(create, wipe bool, topology string, devices int) (res Shape) {
	least := MinimumDevices(topology)
	switch {
	case least == 0:
		return ShapeUnknown
	case !create && (devices != 0 || wipe):
		return ShapeUnrequested
	case !create:
		return ShapeOK
	case devices < least:
		return ShapeTooFew
	case topology == "single" && devices != 1:
		return ShapeNotSingle
	}
	return ShapeOK
}

// ValidAshift accepts sector size exponents from 512 bytes to 64 KiB.
//
// @ ensures res == (9 <= ashift && ashift <= 16)
// @ decreases
func ValidAshift(ashift int) (res bool) { return 9 <= ashift && ashift <= 16 }
