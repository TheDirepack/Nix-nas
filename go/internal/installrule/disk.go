// Package installrule holds the decisions the installer may not get wrong:
// which disk it may erase, and which text from the operator may enter
// local.nix. It is verified with Gobra; the installer package gathers the facts
// and performs the effects.
package installrule

import (
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

const byID = "/dev/disk/by-id/"

// MinimumSectors is 32 GiB in units of 512 bytes. The appliance, one earlier
// generation and the temporary swap file of the installation fit into it.
const MinimumSectors = 67108864

// Disk is what the installer knows about one whole disk.
type Disk struct {
	// Device binds the path in /dev/disk/by-id to the disk behind it.
	Device setuprule.DeviceIdentity
	Serial string
	// Sectors is the size in units of 512 bytes.
	Sectors int64
	// Zones is how the disk accepts writes. ext4 and FAT write at random.
	Zones    storageplanrule.Zones
	ReadOnly bool
	// Medium marks a disk that holds an installer image.
	Medium bool
	// InUse marks a mount, swap or an active holder on any part of the disk.
	InUse bool
	// Member marks a part that belongs to a pool, an array or a volume group.
	Member bool
}

// Verdict is whether a disk can hold the system.
type Verdict int

// Verdicts, in the order Judge checks them.
const (
	Usable Verdict = iota
	NeedsPoolConsent
	IsMedium
	IsInUse
	IsReadOnly
	IsZoned
	IsTooSmall
	HasNoStableName
)

/*@
ghost
decreases
pure func nameByte(b byte) bool {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || b == '_' || b == '.' ||
		b == ':' || b == '=' || b == '@' || b == '+' || b == '#' || b == '-'
}

// StableSpec holds for a direct entry of /dev/disk/by-id.
ghost
decreases
pure func StableSpec(path string) bool {
	return len(byID) < len(path) && path[:len(byID)] == byID && path[len(byID)] != '.' && path[len(byID)] != '-' &&
		forall i int :: { path[i] } len(byID) <= i && i < len(path) ==> nameByte(path[i])
}

// ErasableSpec holds for a disk that can hold the system, that nothing uses and
// that is not the medium.
ghost
decreases
pure func ErasableSpec(d Disk) bool {
	return !d.Medium && !d.InUse && !d.ReadOnly && d.Zones == storageplanrule.Conventional && d.Sectors >= MinimumSectors && StableSpec(d.Device.Path)
}
@*/

// @ ensures res == nameByte(b)
// @ decreases
func isNameByte(b byte) (res bool) {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || b == '_' || b == '.' ||
		b == ':' || b == '=' || b == '@' || b == '+' || b == '#' || b == '-'
}

// @ ensures res == StableSpec(path)
// @ decreases
func stable(path string) (res bool) {
	if len(path) <= len(byID) || path[:len(byID)] != byID || path[len(byID)] == '.' || path[len(byID)] == '-' {
		return false
	}
	// @ invariant len(byID) <= i && i <= len(path)
	// @ invariant forall j int :: { path[j] } len(byID) <= j && j < i ==> nameByte(path[j])
	// @ decreases len(path) - i
	for i := len(byID); i < len(path); i++ {
		if !isNameByte(path[i]) {
			return false
		}
	}
	return true
}

// Judge decides whether d can hold the system.
//
// @ ensures (res == Usable) == (ErasableSpec(d) && !d.Member)
// @ ensures (res == NeedsPoolConsent) == (ErasableSpec(d) && d.Member)
// @ decreases
func Judge(d Disk) (res Verdict) {
	switch {
	case d.Medium:
		return IsMedium
	case d.InUse:
		return IsInUse
	case d.ReadOnly:
		return IsReadOnly
	case d.Zones != storageplanrule.Conventional:
		return IsZoned
	case d.Sectors < MinimumSectors:
		return IsTooSmall
	case !stable(d.Device.Path):
		return HasNoStableName
	case d.Member:
		return NeedsPoolConsent
	}
	return Usable
}

// PoolMember reports a signature of blkid that ties a disk to others or to
// volumes on it, so erasing it can damage more than the disk shows.
//
// @ ensures res == (strings.HasSuffix(signature, "_member") || signature == "btrfs" || signature == "bcache" || signature == "bcachefs" || signature == "ceph_bluestore" || signature == "drbd")
// @ decreases
func PoolMember(signature string) (res bool) {
	return strings.HasSuffix(signature, "_member") || signature == "btrfs" || signature == "bcache" ||
		signature == "bcachefs" || signature == "ceph_bluestore" || signature == "drbd"
}

/*@
ghost
decreases
pure func nameSpec(d Disk) string { return d.Serial != "" ? d.Serial : d.Device.Path }
@*/

// Name is what the operator types to name the disk: its serial number, which
// is also printed on it, or its stable path when it reports none.
//
// @ ensures res == nameSpec(d)
// @ decreases
func Name(d Disk) (res string) {
	if d.Serial != "" {
		return d.Serial
	}
	return d.Device.Path
}

// Consent is what the operator typed after the review.
type Consent struct {
	// Erase must be "ERASE " and the name of the disk.
	Erase string
	// Pool must be "DESTROY POOL" for a disk that belongs to a pool.
	Pool string
}

// PoolPhrase is the extra confirmation for a member of a pool.
const PoolPhrase = "DESTROY POOL"

// Refusal is why a disk may not be erased.
type Refusal int

// Refusals, in the order Authorize checks them.
const (
	Authorized Refusal = iota
	Changed
	NotUsable
	NotConfirmed
	PoolNotConfirmed
)

// Target is a disk that may be erased. Only Authorize builds one with a path.
type Target struct{ disk Disk }

// Authorize permits erasing observed, the disk as read directly before the
// first write. It must be the reviewed disk in every recorded fact, usable, and
// named by what the operator typed.
//
// @ ensures refusal == Authorized ==> res.disk == reviewed && res.disk == observed
// @ ensures refusal == Authorized ==> ErasableSpec(res.disk) && typed.Erase == "ERASE " + nameSpec(res.disk)
// @ ensures refusal == Authorized && res.disk.Member ==> typed.Pool == PoolPhrase
// @ ensures refusal != Authorized ==> res == Target{}
// @ decreases
func Authorize(reviewed, observed Disk, typed Consent) (res Target, refusal Refusal) {
	if reviewed != observed {
		return Target{}, Changed
	}
	verdict := Judge(observed)
	if verdict != Usable && verdict != NeedsPoolConsent {
		return Target{}, NotUsable
	}
	if typed.Erase != "ERASE "+Name(observed) {
		return Target{}, NotConfirmed
	}
	if verdict == NeedsPoolConsent && typed.Pool != PoolPhrase {
		return Target{}, PoolNotConfirmed
	}
	return Target{disk: observed}, Authorized
}

// Device is the identity of the disk that may be erased.
//
// @ ensures res == t.disk.Device
// @ decreases
func (t Target) Device() (res setuprule.DeviceIdentity) { return t.disk.Device }
