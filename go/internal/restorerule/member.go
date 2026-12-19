// Package restorerule holds the pure decisions of state-bundle restore:
// which archive members are admitted, which bundle compatible, how payloads
// are matched with the manifest, and which rollback bundles are pruned. Every
// function is verified with Gobra; internal/nasstate performs the I/O and
// acts only on these verdicts.
package restorerule

import "github.com/TheDirepack/Nix-nas/go/internal/staterule"

// The tar type flags restore accepts (archive/tar.TypeReg and TypeDir).
const (
	TypeReg byte = '0'
	TypeDir byte = '5'
)

// MemberVerdict is the outcome of Member, in the order the conditions are
// checked.
type MemberVerdict int

const (
	MemberAdmitted    MemberVerdict = 0
	TooManyMembers    MemberVerdict = 1
	MetadataTooLarge  MemberVerdict = 2
	UnsafeName        MemberVerdict = 3
	DuplicateMember   MemberVerdict = 4
	UnsupportedMember MemberVerdict = 5
	MemberTooLarge    MemberVerdict = 6
)

/*@
// MemberSpec is the admission rule: only regular files and directories pass,
// each name once, with no sparse encoding, within the member, metadata and
// size limits.
ghost
decreases
pure func MemberSpec(index, maxIndex, metadata, maxMetadata int64, nameOK, duplicate bool, typeflag byte, sparse bool, size, total, limit int64) MemberVerdict {
	return index > maxIndex ? TooManyMembers :
		metadata > maxMetadata ? MetadataTooLarge :
		!nameOK ? UnsafeName :
		duplicate ? DuplicateMember :
		(typeflag != TypeReg && typeflag != TypeDir) || sparse ? UnsupportedMember :
		(size < 0 || size > limit-total) ? MemberTooLarge :
		MemberAdmitted
}
@*/

// Member decides whether the index-th archive member may be extracted.
// nameOK is the result of staterule.ValidMemberName on MemberKey, duplicate
// says that name was seen before, sparse that a GNU sparse record is present.
// total is the byte sum of the members admitted so far.
//
// @ requires 0 <= total && total <= limit
// @ ensures res == MemberSpec(index, maxIndex, metadata, maxMetadata, nameOK, duplicate, typeflag, sparse, size, total, limit)
// @ ensures res == MemberAdmitted ==> nameOK && !duplicate && (typeflag == TypeReg || typeflag == TypeDir) && !sparse
// @ ensures res == MemberAdmitted ==> 0 <= size && size <= limit-total && newTotal == total+size && newTotal <= limit
// @ ensures res != MemberAdmitted ==> newTotal == total
// @ decreases
func Member(index, maxIndex, metadata, maxMetadata int64, nameOK, duplicate bool, typeflag byte, sparse bool, size, total, limit int64) (res MemberVerdict, newTotal int64) {
	if index > maxIndex {
		return TooManyMembers, total
	}
	if metadata > maxMetadata {
		return MetadataTooLarge, total
	}
	if !nameOK {
		return UnsafeName, total
	}
	if duplicate {
		return DuplicateMember, total
	}
	if typeflag != TypeReg && typeflag != TypeDir {
		return UnsupportedMember, total
	}
	if sparse {
		return UnsupportedMember, total
	}
	next, ok := staterule.Admit(total, size, limit)
	if !ok {
		return MemberTooLarge, total
	}
	return MemberAdmitted, next
}

// MemberKey is the name a member is checked and recorded under: a directory
// name loses its conventional trailing slash.
//
// @ ensures typeflag == TypeDir && len(name) > 0 && name[len(name)-1] == '/' ==> res == name[:len(name)-1]
// @ ensures !(typeflag == TypeDir && len(name) > 0 && name[len(name)-1] == '/') ==> res == name
// @ decreases
func MemberKey(name string, typeflag byte) (res string) {
	if typeflag == TypeDir && len(name) > 0 && name[len(name)-1] == '/' {
		return name[:len(name)-1]
	}
	return name
}
