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
	Repeated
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

/*@
// Unique holds when no name appears twice.
ghost
opaque
decreases len(names)
pure func Unique(names seq[string]) bool {
	return len(names) == 0 || (Unique(names[:len(names)-1]) && !(names[len(names)-1] elem names[:len(names)-1]))
}

ghost
requires Unique(names) && !(name elem names)
ensures Unique(names ++ seq[string]{name})
decreases
func extendUnique(names seq[string], name string) {
	longer := names ++ seq[string]{name}
	assert longer[:len(longer)-1] == names && longer[len(longer)-1] == name
	assert reveal Unique(longer)
}
@*/

// sameDisk compares what the kernel and the operator each use to name a disk.
//
// @ ensures res == (a.Path == b.Path || a.MajorMinor == b.MajorMinor)
// @ decreases
func sameDisk(a, b DeviceIdentity) (res bool) {
	return a.Path == b.Path || a.MajorMinor == b.MajorMinor
}

// newDisk reports that disk is none of the first n disks, under any path.
//
// @ requires 0 <= n && n <= len(disks)
// @ requires len(paths) == n && len(numbers) == n
// @ preserves forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> acc(&disks[i], 1/16)
// @ preserves forall i int :: { &disks[i] } 0 <= i && i < n ==> disks[i].Path == paths[i] && disks[i].MajorMinor == numbers[i]
// @ ensures res ==> !(disk.Path elem paths) && !(disk.MajorMinor elem numbers)
// @ decreases
func newDisk(disks []DeviceIdentity, n int, disk DeviceIdentity /*@, ghost paths seq[string], ghost numbers seq[string] @*/) (res bool) {
	// @ invariant forall j int :: { &disks[j] } 0 <= j && j < len(disks) ==> acc(&disks[j], 1/16)
	// @ invariant forall j int :: { &disks[j] } 0 <= j && j < n ==> disks[j].Path == paths[j] && disks[j].MajorMinor == numbers[j]
	// @ invariant 0 <= i && i <= n
	// @ invariant forall j int :: { paths[j] } 0 <= j && j < i ==> paths[j] != disk.Path
	// @ invariant forall j int :: { numbers[j] } 0 <= j && j < i ==> numbers[j] != disk.MajorMinor
	// @ decreases n - i
	for i := 0; i < n; i++ {
		// @ assert disks[i].Path == paths[i] && disks[i].MajorMinor == numbers[i]
		if sameDisk(disks[i], disk) {
			return false
		}
	}
	return true
}

// @ preserves forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> acc(&disks[i], 1/8)
// @ ensures res ==> Unique(paths) && Unique(numbers) && len(paths) == len(disks) && len(numbers) == len(disks)
// @ ensures res ==> forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> disks[i].Path == paths[i] && disks[i].MajorMinor == numbers[i]
// @ decreases
func allDistinct(disks []DeviceIdentity) (res bool /*@, ghost paths seq[string], ghost numbers seq[string] @*/) {
	// @ paths, numbers = seq[string]{}, seq[string]{}
	// @ assert reveal Unique(paths)
	// @ invariant forall j int :: { &disks[j] } 0 <= j && j < len(disks) ==> acc(&disks[j], 1/8)
	// @ invariant 0 <= n && n <= len(disks) && len(paths) == n && len(numbers) == n
	// @ invariant forall j int :: { &disks[j] } 0 <= j && j < n ==> disks[j].Path == paths[j] && disks[j].MajorMinor == numbers[j]
	// @ invariant Unique(paths) && Unique(numbers)
	// @ decreases len(disks) - n
	for n := 0; n < len(disks); n++ {
		disk := disks[n]
		if !newDisk(disks, n, disk /*@, paths, numbers @*/) {
			return false /*@, paths, numbers @*/
		}
		// @ extendUnique(paths, disk.Path)
		// @ extendUnique(numbers, disk.MajorMinor)
		// @ paths = paths ++ seq[string]{disk.Path}
		// @ numbers = numbers ++ seq[string]{disk.MajorMinor}
	}
	return true /*@, paths, numbers @*/
}

// @ preserves forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> acc(&captured[i], 1/8)
// @ ensures len(res) == len(captured)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i]) && res[i] == captured[i]
// @ decreases
func copyDevices(captured []DeviceIdentity) (res []DeviceIdentity) {
	res = make([]DeviceIdentity, len(captured))
	copy(res, captured /*@, perm(1/16) @*/)
	return res
}

// review checks everything the operator decided, in order.
//
// @ preserves forall i int :: { &reviewed[i] } 0 <= i && i < len(reviewed) ==> acc(&reviewed[i], 1/4)
// @ preserves forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> acc(&captured[i], 1/4)
// @ preserves forall i int :: { &confirmed[i] } 0 <= i && i < len(confirmed) ==> acc(&confirmed[i], 1/2)
// @ ensures res == Approved ==> len(captured) > 0 && destructive && !started
// @ ensures res == Approved ==> len(captured) == len(reviewed) && len(captured) == len(confirmed)
// @ ensures res == Approved ==> forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> captured[i] == reviewed[i]
// @ ensures res == Approved ==> forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> confirms(confirmed, captured[i].Path)
// @ decreases
func review(reviewed, captured []DeviceIdentity, confirmed []string, destructive, started bool) (res Refusal) {
	if len(captured) == 0 {
		return NothingToCreate
	}
	if len(confirmed) != len(captured) {
		return Unconfirmed
	}
	if !destructive {
		return NotDestructive
	}
	if !sameDevices(reviewed, captured) {
		return Changed
	}
	if !allConfirmed(captured, confirmed) {
		return Unconfirmed
	}
	if started {
		return AlreadyStarted
	}
	return Approved
}

// distinctReview also requires that no disk appears twice.
//
// @ preserves forall i int :: { &reviewed[i] } 0 <= i && i < len(reviewed) ==> acc(&reviewed[i], 1/4)
// @ preserves forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> acc(&disks[i], 1/2)
// @ preserves forall i int :: { &confirmed[i] } 0 <= i && i < len(confirmed) ==> acc(&confirmed[i], 1/2)
// @ ensures res == Approved ==> len(disks) > 0 && destructive && !started
// @ ensures res == Approved ==> len(disks) == len(reviewed) && len(disks) == len(confirmed)
// @ ensures res == Approved ==> forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> disks[i] == reviewed[i]
// @ ensures res == Approved ==> forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> confirms(confirmed, disks[i].Path)
// @ ensures res == Approved ==> Unique(paths) && Unique(numbers) && len(paths) == len(disks) && len(numbers) == len(disks)
// @ ensures res == Approved ==> forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> disks[i].Path == paths[i] && disks[i].MajorMinor == numbers[i]
// @ decreases
func distinctReview(reviewed, disks []DeviceIdentity, confirmed []string, destructive, started bool) (res Refusal /*@, ghost paths seq[string], ghost numbers seq[string] @*/) {
	distinct /*@, ps, ns @*/ := allDistinct(disks)
	res = review(reviewed, disks, confirmed, destructive, started)
	if res == Approved && !distinct {
		return Repeated /*@, ps, ns @*/
	}
	return res /*@, ps, ns @*/
}

// Approve authorizes overwriting captured, the disks observed immediately
// before the mutation. They must be exactly the reviewed disks, each path must
// be confirmed, no disk may appear twice, and no earlier run may have started
// a storage mutation. The checks run on a copy that becomes the approval, so
// later changes to captured cannot add a disk to it.
//
// @ preserves forall i int :: { &reviewed[i] } 0 <= i && i < len(reviewed) ==> acc(&reviewed[i], 1/4)
// @ preserves forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> acc(&captured[i], 1/8)
// @ preserves forall i int :: { &confirmed[i] } 0 <= i && i < len(confirmed) ==> acc(&confirmed[i], 1/2)
// @ ensures refusal != Approved ==> len(res.disks) == 0
// @ ensures refusal == Approved ==> forall i int :: { &res.disks[i] } 0 <= i && i < len(res.disks) ==> acc(&res.disks[i])
// @ ensures refusal == Approved ==> len(res.disks) > 0 && destructive && !started
// @ ensures refusal == Approved ==> len(res.disks) == len(captured) && len(res.disks) == len(reviewed) && len(res.disks) == len(confirmed)
// @ ensures refusal == Approved ==> forall i int :: { &res.disks[i] } 0 <= i && i < len(res.disks) ==> res.disks[i] == reviewed[i]
// @ ensures refusal == Approved ==> forall i int :: { &res.disks[i] } 0 <= i && i < len(res.disks) ==> res.disks[i] == captured[i]
// @ ensures refusal == Approved ==> forall i int :: { &res.disks[i] } 0 <= i && i < len(res.disks) ==> confirms(confirmed, res.disks[i].Path)
// @ ensures refusal == Approved ==> Unique(paths) && Unique(numbers) && len(paths) == len(res.disks) && len(numbers) == len(res.disks)
// @ ensures refusal == Approved ==> forall i int :: { &res.disks[i] } 0 <= i && i < len(res.disks) ==> res.disks[i].Path == paths[i] && res.disks[i].MajorMinor == numbers[i]
// @ decreases
func Approve(reviewed, captured []DeviceIdentity, confirmed []string, destructive, started bool) (res ApprovedDevices, refusal Refusal /*@, ghost paths seq[string], ghost numbers seq[string] @*/) {
	disks := copyDevices(captured)
	refusal /*@, paths, numbers @*/ = distinctReview(reviewed, disks, confirmed, destructive, started)
	if refusal != Approved {
		return ApprovedDevices{}, refusal /*@, paths, numbers @*/
	}
	return ApprovedDevices{disks: disks}, Approved /*@, paths, numbers @*/
}

// Devices are the approved disks in reviewed order.
//
// @ pure
// @ ensures res === a.disks
// @ decreases
func (a ApprovedDevices) Devices() (res []DeviceIdentity) { return a.disks }
