// Package storageplanrule decides which disks the first-start storage worker may
// overwrite, what plan it receives and which storage intent a journal records.
// Every function is pure over its inputs and verified with Gobra; nassetup
// performs the effects and acts only on these verdicts.
package storageplanrule

import (
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// Reviewed is the disk identities captured when the plan digest was computed.
// Review is the only constructor.
type Reviewed struct{ disks []setuprule.DeviceIdentity }

// Observed is the disk identities captured by the recheck immediately before
// the mutation. Observe is the only constructor; a Reviewed value cannot stand
// in for it.
type Observed struct{ disks []setuprule.DeviceIdentity }

// @ preserves forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> acc(&captured[i], 1/8)
// @ ensures len(res) == len(captured)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i]) && res[i] == captured[i]
// @ decreases
func copyDisks(captured []setuprule.DeviceIdentity) (res []setuprule.DeviceIdentity) {
	res = make([]setuprule.DeviceIdentity, len(captured))
	copy(res, captured /*@, perm(1/16) @*/)
	return res
}

// Review records the identities a plan was reviewed with, on a private copy.
//
// @ preserves forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> acc(&captured[i], 1/8)
// @ ensures len(res.disks) == len(captured)
// @ ensures forall i int :: { &res.disks[i] } 0 <= i && i < len(res.disks) ==> acc(&res.disks[i]) && res.disks[i] == captured[i]
// @ decreases
func Review(captured []setuprule.DeviceIdentity) (res Reviewed) {
	return Reviewed{disks: copyDisks(captured)}
}

// Observe records the identities the recheck read, on a private copy.
//
// @ preserves forall i int :: { &captured[i] } 0 <= i && i < len(captured) ==> acc(&captured[i], 1/8)
// @ ensures len(res.disks) == len(captured)
// @ ensures forall i int :: { &res.disks[i] } 0 <= i && i < len(res.disks) ==> acc(&res.disks[i]) && res.disks[i] == captured[i]
// @ decreases
func Observe(captured []setuprule.DeviceIdentity) (res Observed) {
	return Observed{disks: copyDisks(captured)}
}

// Verdict is what storage may do.
type Verdict int

// Verdicts, in the order Authorize checks them.
const (
	Reuse Verdict = iota
	NoPool
	Empty
	Unconfirmed
	NotDestructive
	Changed
	AlreadyStarted
	Repeated
	Create
)

// Authorize decides which disks the storage worker may overwrite. An existing
// pool overwrites none. Otherwise the plan must create a pool and the observed
// disks must be exactly the reviewed ones, each confirmed, with destruction
// allowed and no earlier storage mutation. Only Create returns disks, and they
// are the observed ones.
//
// @ preserves forall i int :: { &r.disks[i] } 0 <= i && i < len(r.disks) ==> acc(&r.disks[i], 1/4)
// @ preserves forall i int :: { &o.disks[i] } 0 <= i && i < len(o.disks) ==> acc(&o.disks[i], 1/8)
// @ preserves forall i int :: { &confirmed[i] } 0 <= i && i < len(confirmed) ==> acc(&confirmed[i], 1/2)
// @ ensures disks === a.Devices()
// @ ensures v != Create ==> len(disks) == 0
// @ ensures v == Reuse ==> poolPresent
// @ ensures v == NoPool ==> !poolPresent && !createPool
// @ ensures v == Create ==> !poolPresent && createPool && destructive && !started
// @ ensures v == Create ==> len(disks) > 0 && len(disks) == len(o.disks) && len(o.disks) == len(r.disks) && len(o.disks) == len(confirmed)
// @ ensures v == Create ==> forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> acc(&disks[i], _) && disks[i] == o.disks[i] && disks[i] == r.disks[i]
// @ decreases
func Authorize(poolPresent, createPool bool, r Reviewed, o Observed, confirmed []string, destructive, started bool) (a setuprule.ApprovedDevices, v Verdict /*@, ghost disks []setuprule.DeviceIdentity @*/) {
	if poolPresent {
		return setuprule.ApprovedDevices{}, Reuse /*@, nil @*/
	}
	if !createPool {
		return setuprule.ApprovedDevices{}, NoPool /*@, nil @*/
	}
	approved, refusal /*@, paths, numbers @*/ := setuprule.Approve(r.disks, o.disks, confirmed, destructive, started)
	switch refusal {
	case setuprule.Approved:
		return approved, Create /*@, approved.Devices() @*/
	case setuprule.NothingToCreate:
		return setuprule.ApprovedDevices{}, Empty /*@, nil @*/
	case setuprule.Unconfirmed:
		return setuprule.ApprovedDevices{}, Unconfirmed /*@, nil @*/
	case setuprule.NotDestructive:
		return setuprule.ApprovedDevices{}, NotDestructive /*@, nil @*/
	case setuprule.Changed:
		// The tail return maps a changed recheck to the Changed verdict.
	case setuprule.AlreadyStarted:
		return setuprule.ApprovedDevices{}, AlreadyStarted /*@, nil @*/
	case setuprule.Repeated:
		return setuprule.ApprovedDevices{}, Repeated /*@, nil @*/
	}
	return setuprule.ApprovedDevices{}, Changed /*@, nil @*/
}

/*@
ghost
decreases
pure func startWord(start string) string { return start == "" ? "-" : start }

// wrote holds when res holds the six lines of d at base.
ghost
requires forall x int :: { &res[x] } 0 <= x && x < len(res) ==> acc(&res[x], _)
requires 0 <= base && base+6 <= len(res)
decreases
pure func wrote(res []string, base int, d setuprule.DeviceIdentity) bool {
	return res[base] == d.Path && res[base+1] == d.MajorMinor && res[base+2] == d.SysPath &&
		res[base+3] == d.DiskSeq && res[base+4] == startWord(d.Start) && res[base+5] == d.Size
}
@*/

// putDisk writes the six lines of disk at base and nothing else.
//
// @ requires 0 <= base && base+6 <= len(res)
// @ preserves forall x int :: { &res[x] } 0 <= x && x < len(res) ==> acc(&res[x])
// @ ensures wrote(res, base, disk)
// @ ensures forall x int :: { res[x] } 0 <= x && x < len(res) && (x < base || base+6 <= x) ==> res[x] == old(res[x])
// @ decreases
func putDisk(res []string, base int, disk setuprule.DeviceIdentity) {
	res[base] = disk.Path
	res[base+1] = disk.MajorMinor
	res[base+2] = disk.SysPath
	res[base+3] = disk.DiskSeq
	res[base+4] = disk.Start
	if disk.Start == "" {
		res[base+4] = "-"
	}
	res[base+5] = disk.Size
}

// PlanLines renders the plan nas-setup-storage reads: the encryption word, then
// either "existing" or the pool layout followed by six lines for each approved
// disk. The disks are the approved set, in order, and no others.
//
// @ requires disks === a.Devices()
// @ preserves forall i int :: { &disks[i] } 0 <= i && i < len(disks) ==> acc(&disks[i], 1/8)
// @ ensures len(res) >= 2
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures res[0] == (encrypted ? "encrypted" : "unencrypted")
// @ ensures len(disks) == 0 ==> len(res) == 2 && res[1] == "existing"
// @ ensures len(disks) > 0 ==> len(res) == 6 + 6*len(disks)
// @ ensures len(disks) > 0 ==> res[1] == "create" && res[2] == topology && res[3] == strconv.ItoaSpec(ashift) && res[4] == (wipe ? "wipe" : "keep") && res[5] == strconv.ItoaSpec(len(disks))
// @ ensures len(disks) > 0 ==> forall j int :: { &disks[j] } 0 <= j && j < len(disks) ==> wrote(res, 6+6*j, disks[j])
// @ decreases
func PlanLines(encrypted bool, topology string, ashift int, wipe bool, a setuprule.ApprovedDevices /*@, ghost disks []setuprule.DeviceIdentity @*/) (res []string) {
	d := a.Devices()
	// @ assert d === disks
	encryption := "unencrypted"
	if encrypted {
		encryption = "encrypted"
	}
	if len(d) == 0 {
		res = make([]string, 2)
		res[0], res[1] = encryption, "existing"
		return res
	}
	res = make([]string, 6+6*len(d))
	res[0], res[1], res[2] = encryption, "create", topology
	res[3] = strconv.Itoa(ashift)
	res[4] = "keep"
	if wipe {
		res[4] = "wipe"
	}
	res[5] = strconv.Itoa(len(d))
	// @ invariant 0 <= i && i <= len(d)
	// @ invariant len(res) == 6 + 6*len(d)
	// @ invariant forall j int :: { &d[j] } 0 <= j && j < len(d) ==> acc(&d[j], 1/8)
	// @ invariant forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
	// @ invariant res[0] == encryption && res[1] == "create" && res[2] == topology && res[3] == strconv.ItoaSpec(ashift) && res[4] == (wipe ? "wipe" : "keep") && res[5] == strconv.ItoaSpec(len(d))
	// @ invariant forall j int :: { &d[j] } 0 <= j && j < i ==> wrote(res, 6+6*j, d[j])
	// @ decreases len(d) - i
	for i := 0; i < len(d); i++ {
		putDisk(res, 6+6*i, d[i])
	}
	return res
}

// Storage intents a journal records before the storage step starts.
const (
	MutationCreate = "create"
	MutationReuse  = "reuse"
)

// Mutation is the storage intent to record before the storage step starts.
// Once the step has a record, the intent already recorded stands; before that
// it follows the current decision, so a stale label of a run that never
// started the step cannot describe a pool this run creates.
//
// @ ensures stepStarted && recorded != "" ==> res == recorded
// @ ensures !(stepStarted && recorded != "") && approved > 0 ==> res == MutationCreate
// @ ensures !(stepStarted && recorded != "") && approved <= 0 ==> res == MutationReuse
// @ decreases
func Mutation(approved int, recorded string, stepStarted bool) (res string) {
	if stepStarted && recorded != "" {
		return recorded
	}
	if approved > 0 {
		return MutationCreate
	}
	return MutationReuse
}

// Started reports that an earlier run may have started the storage mutation.
// Any recorded intent counts, including one this build does not recognize.
//
// @ ensures res == (hasStep && recorded != "")
// @ decreases
func Started(recorded string, hasStep bool) (res bool) { return hasStep && recorded != "" }

// ReconcilePoolRequired reports that acknowledging an interrupted storage step
// needs the pool to exist: every recorded intent except an adopted pool, so an
// unrecognized one is checked too.
//
// @ ensures res == (recorded != MutationReuse)
// @ decreases
func ReconcilePoolRequired(recorded string) (res bool) { return recorded != MutationReuse }
