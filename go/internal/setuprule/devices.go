package setuprule

// DeviceIdentity binds a device path to the physical disk behind it. The
// kernel can hand the same path to a different disk after a reboot or
// hot-plug, so a path alone never identifies a reviewed disk.
type DeviceIdentity struct {
	Path       string `json:"path"`
	MajorMinor string `json:"majorMinor"`
	SysPath    string `json:"sysPath"`
	DiskSeq    string `json:"diskSeq"`
	Start      string `json:"start"`
	Size       string `json:"size"`
}

// Refusal is why disks may not be overwritten.
type Refusal int

// Refusals, in the order Approve checks them.
const (
	Approved Refusal = iota
	NothingToCreate
	Unconfirmed
	NotDestructive
	Changed
	AlreadyStarted
)

// ApprovedDevices are the disks first start may overwrite. Only Approve builds
// a nonempty value; the zero value lets the helper adopt an existing pool only.
type ApprovedDevices struct{ disks []DeviceIdentity }

/*@
ghost
requires forall i int :: { &confirmed[i] } 0 <= i && i < len(confirmed) ==> acc(&confirmed[i], _)
decreases
pure func confirms(confirmed []string, path string) bool {
	return exists i int :: { &confirmed[i] } 0 <= i && i < len(confirmed) && confirmed[i] == path
}
@*/

// @ preserves forall i int :: { &confirmed[i] } 0 <= i && i < len(confirmed) ==> acc(&confirmed[i], 1/8)
// @ ensures res == confirms(confirmed, path)
// @ decreases
func contains(confirmed []string, path string) (res bool) {
	// @ invariant forall j int :: { &confirmed[j] } 0 <= j && j < len(confirmed) ==> acc(&confirmed[j], 1/8)
	// @ invariant 0 <= i && i <= len(confirmed)
	// @ invariant forall j int :: { &confirmed[j] } 0 <= j && j < i ==> confirmed[j] != path
	// @ decreases len(confirmed) - i
	for i := 0; i < len(confirmed); i++ {
		if confirmed[i] == path {
			return true
		}
	}
	return false
}

// sameDevice compares the whole identity, not only the path.
//
// @ ensures res == (a == b)
// @ decreases
func sameDevice(a, b DeviceIdentity) (res bool) { return a == b }

// @ preserves forall i int :: { &reviewed[i] } 0 <= i && i < len(reviewed) ==> acc(&reviewed[i], 1/8)
// @ preserves forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> acc(&captured[i], 1/8)
// @ ensures res ==> len(reviewed) == len(captured)
// @ ensures res ==> forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> captured[i] == reviewed[i]
// @ decreases
func sameDevices(reviewed, captured []DeviceIdentity) (res bool) {
	if len(reviewed) != len(captured) {
		return false
	}
	// @ invariant forall j int :: { &reviewed[j] } 0 <= j && j < len(reviewed) ==> acc(&reviewed[j], 1/8)
	// @ invariant forall j int :: { &captured[j] } 0 <= j && j < len(captured) ==> acc(&captured[j], 1/8)
	// @ invariant 0 <= i && i <= len(captured) && len(reviewed) == len(captured)
	// @ invariant forall j int :: { &captured[j] } 0 <= j && j < i ==> captured[j] == reviewed[j]
	// @ decreases len(captured) - i
	for i := 0; i < len(captured); i++ {
		if !sameDevice(captured[i], reviewed[i]) {
			return false
		}
	}
	return true
}

// @ preserves forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> acc(&captured[i], 1/8)
// @ preserves forall i int :: { &confirmed[i] } 0 <= i && i < len(confirmed) ==> acc(&confirmed[i], 1/4)
// @ ensures res ==> forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> confirms(confirmed, captured[i].Path)
// @ decreases
func allConfirmed(captured []DeviceIdentity, confirmed []string) (res bool) {
	// @ invariant forall j int :: { &captured[j] } 0 <= j && j < len(captured) ==> acc(&captured[j], 1/8)
	// @ invariant forall j int :: { &confirmed[j] } 0 <= j && j < len(confirmed) ==> acc(&confirmed[j], 1/4)
	// @ invariant 0 <= i && i <= len(captured)
	// @ invariant forall j int :: { &captured[j] } 0 <= j && j < i ==> confirms(confirmed, captured[j].Path)
	// @ decreases len(captured) - i
	for i := 0; i < len(captured); i++ {
		if !contains(confirmed, captured[i].Path) {
			return false
		}
	}
	return true
}

// Approve authorizes overwriting captured, the disks observed immediately
// before the mutation. They must be exactly the reviewed disks, each path must
// be confirmed, and no earlier run may have started a storage mutation.
//
// @ preserves forall i int :: { &reviewed[i] } 0 <= i && i < len(reviewed) ==> acc(&reviewed[i], 1/4)
// @ preserves forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> acc(&captured[i], 1/4)
// @ preserves forall i int :: { &confirmed[i] } 0 <= i && i < len(confirmed) ==> acc(&confirmed[i], 1/2)
// @ ensures refusal != Approved ==> len(res.disks) == 0
// @ ensures refusal == Approved ==> res.disks === captured && len(captured) > 0 && destructive && !started
// @ ensures refusal == Approved ==> len(captured) == len(reviewed) && len(captured) == len(confirmed)
// @ ensures refusal == Approved ==> forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> captured[i] == reviewed[i]
// @ ensures refusal == Approved ==> forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> confirms(confirmed, captured[i].Path)
// @ decreases
func Approve(reviewed, captured []DeviceIdentity, confirmed []string, destructive, started bool) (res ApprovedDevices, refusal Refusal) {
	if len(captured) == 0 {
		return ApprovedDevices{}, NothingToCreate
	}
	if len(confirmed) != len(captured) {
		return ApprovedDevices{}, Unconfirmed
	}
	if !destructive {
		return ApprovedDevices{}, NotDestructive
	}
	if !sameDevices(reviewed, captured) {
		return ApprovedDevices{}, Changed
	}
	if !allConfirmed(captured, confirmed) {
		return ApprovedDevices{}, Unconfirmed
	}
	if started {
		return ApprovedDevices{}, AlreadyStarted
	}
	return ApprovedDevices{disks: captured}, Approved
}

// Devices are the approved disks in reviewed order.
//
// @ ensures res === a.disks
// @ decreases
func (a ApprovedDevices) Devices() (res []DeviceIdentity) { return a.disks }
