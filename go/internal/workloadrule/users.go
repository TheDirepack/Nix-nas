package workloadrule

// Each application with a user namespace of its own owns one range of host
// user and group IDs. The region lies above the subordinate IDs of accounts and
// the build users of Nix, and within the range that systemd reserves for
// containers. modules/nas/config/validation.nix keeps accounts out of it.
const (
	HostIDFirst = 0x35000000
	HostIDLast  = 0x6fffffff
	HostIDCount = 65536
	hostIDSlots = 15104
)

/*@
// HostRangeSpec holds for a whole slot of the region: never root, an account or
// a range that lies across two slots.
ghost
decreases
pure func HostRangeSpec(first int) bool {
	return HostIDFirst <= first && first+HostIDCount-1 <= HostIDLast && (first-HostIDFirst)%HostIDCount == 0
}

// Two ranges either are the same or have no ID in common.
ghost
requires HostRangeSpec(a) && HostRangeSpec(b) && a != b
requires a <= id && id < a+HostIDCount
ensures !(b <= id && id < b+HostIDCount)
decreases
func rangesApart(a, b, id int) {
	assert (a-HostIDFirst)/HostIDCount != (b-HostIDFirst)/HostIDCount
}
@*/

// HostIDs returns the first host ID of the range that a seed selects. The seed
// comes from the name of the application alone, so the range survives a reapply
// and every change to another application.
//
// @ requires 0 <= seed
// @ ensures HostRangeSpec(res)
// @ ensures res == HostIDFirst+seed%hostIDSlots*HostIDCount
// @ decreases
func HostIDs(seed int) (res int) { return HostIDFirst + seed%hostIDSlots*HostIDCount }

// SharedIDs returns the first range in taken that first also names, or -1. By
// rangesApart, -1 means that no ID of the new range has another owner.
//
// @ requires acc(taken, 1/2)
// @ ensures acc(taken, 1/2) && -1 <= res && res < len(taken)
// @ ensures res >= 0 ==> taken[res] == first
// @ ensures res < 0 ==> forall j int :: { taken[j] } 0 <= j && j < len(taken) ==> taken[j] != first
// @ decreases
func SharedIDs(taken []int, first int) (res int) {
	// @ invariant acc(taken, 1/2)
	// @ invariant 0 <= i && i <= len(taken)
	// @ invariant forall j int :: { taken[j] } 0 <= j && j < i ==> taken[j] != first
	// @ decreases len(taken) - i
	for i := 0; i < len(taken); i++ {
		if taken[i] == first {
			return i
		}
	}
	return -1
}
