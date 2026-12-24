// Package backuprule holds the backup-status decisions that must fail
// closed: where a repository path lies relative to the managed pool, how the
// kernel's mount table is decoded, and which locations count as independent
// or ready. Every function is pure over its inputs and verified with Gobra;
// backupstatus performs the reads.
package backuprule

// Location is where a configured Restic repository lives.
type Location int

const (
	Unavailable Location = iota
	Invalid
	Unverified
	Volatile
	SamePool
	SystemDisk
	OffPool
	Network
	// ThisHost is a network backend whose endpoint is this machine.
	ThisHost
)

/*@
ghost
decreases
pure func octalSpec(c byte) bool { return '0' <= c && c <= '7' }

// UnderSpec holds when p is root or lies below it, component-wise.
ghost
decreases
pure func UnderSpec(p, root string) bool {
	return p == root || root == "/" ||
		(len(root) < len(p) && p[:len(root)] == root && p[len(root)] == '/')
}
@*/

// @ ensures res == octalSpec(c)
// @ decreases
func isOctal(c byte) (res bool) { return '0' <= c && c <= '7' }

// UnescapeMountField decodes the \ooo escapes the kernel writes for space,
// tab, newline and backslash in mountinfo fields. Other bytes, including any
// backslash not followed by three octal digits, are kept.
//
// @ ensures len(res) <= len(field)
// @ decreases
func UnescapeMountField(field string) (res string) {
	out := make([]byte, 0, len(field))
	i := 0
	// @ invariant 0 <= i && i <= len(field)
	// @ invariant acc(out) && len(out) <= i
	// @ decreases len(field) - i
	for i < len(field) {
		c := field[i]
		if c == '\\' && i+3 < len(field) && isOctal(field[i+1]) && isOctal(field[i+2]) && isOctal(field[i+3]) && field[i+1] <= '3' {
			c = (field[i+1]-'0')*64 + (field[i+2]-'0')*8 + (field[i+3] - '0')
			i += 3
		}
		out = append( /*@ perm(1/2), @*/ out, c)
		i++
	}
	return string(out)
}

// Under reports whether the clean path p is root or lies below it.
//
// @ ensures res == UnderSpec(p, root)
// @ decreases
func Under(p, root string) (res bool) {
	return p == root || root == "/" || (len(root) < len(p) && p[:len(root)] == root && p[len(root)] == '/')
}

// OnPool reports whether a ZFS dataset source belongs to pool.
//
// @ ensures res == (source == pool || (pool != "/" && UnderSpec(source, pool)))
// @ decreases
func OnPool(source, pool string) (res bool) {
	return source == pool || (pool != "/" && len(pool) < len(source) && source[:len(pool)] == pool && source[len(pool)] == '/')
}

// LocalLocation classifies a local repository path. underPool holds when its
// lexical or resolved path is below the pool mount; the mount fields describe
// the filesystem holding the resolved path, and found is false when no mount
// contains it or the mount table is unreadable.
//
// @ ensures underPool ==> res == SamePool
// @ ensures !underPool && found && zfsOnPool ==> res == SamePool
// @ ensures !underPool && !found ==> res == Unverified
// @ ensures res == SamePool || res == Unverified || res == Volatile || res == SystemDisk || res == OffPool
// @ decreases
func LocalLocation(underPool, found, zfsOnPool, volatile, rootMount bool) (res Location) {
	switch {
	case underPool:
		return SamePool
	case !found:
		return Unverified
	case zfsOnPool:
		return SamePool
	case volatile:
		return Volatile
	case rootMount:
		return SystemDisk
	}
	return OffPool
}

// NetworkLocation classifies a network backend. An endpoint on this host
// shares its fate with the appliance, so it is never an independent copy.
//
// @ ensures thisHost ==> res == ThisHost
// @ ensures !thisHost ==> res == Network
// @ decreases
func NetworkLocation(thisHost bool) (res Location) {
	if thisHost {
		return ThisHost
	}
	return Network
}

// Independent reports a location that survives loss of the managed pool and
// the boot disk.
//
// @ ensures res == (l == Network || l == OffPool)
// @ decreases
func Independent(l Location) (res bool) { return l == Network || l == OffPool }

// Ready reports a location that may claim an off-pool copy at install time.
// A path that currently resolves to the root filesystem is accepted: at boot
// its intended disk may not be mounted yet, and status reports it.
//
// @ ensures res == (l == Network || l == OffPool || l == SystemDisk)
// @ decreases
func Ready(l Location) (res bool) { return l == Network || l == OffPool || l == SystemDisk }

// snapshotPrefix starts the name of every snapshot a backup run takes.
const snapshotPrefix = "nas-v2-restic-"

/*@
// numberSpec holds when s[from:to] is a decimal number as %d prints a positive
// one: no sign, no leading zero, at most 20 digits.
ghost
decreases
pure func numberSpec(s string, from, to int) bool {
	return 0 <= from && from < to && to <= len(s) && to-from <= 20 && s[from] != '0' &&
		forall i int :: { s[i] } from <= i && i < to ==> '0' <= s[i] && s[i] <= '9'
}

// SnapshotNameSpec is nas-v2-restic-<time>-<process>, with the second dash at dash.
ghost
decreases
pure func SnapshotNameSpec(s string, dash int) bool {
	return 14 < dash && dash < len(s) && s[:14] == snapshotPrefix && s[dash] == '-' &&
		numberSpec(s, 14, dash) && numberSpec(s, dash+1, len(s))
}
@*/

// @ requires 0 <= from && from <= len(s)
// @ ensures from <= end && end <= len(s)
// @ ensures ok ==> numberSpec(s, from, end)
// @ ensures ok ==> end == len(s) || s[end] < '0' || '9' < s[end]
// @ decreases
func number(s string, from int) (end int, ok bool) {
	end = from
	// @ invariant from <= end && end <= len(s)
	// @ invariant forall i int :: { s[i] } from <= i && i < end ==> '0' <= s[i] && s[i] <= '9'
	// @ decreases len(s) - end
	for end < len(s) && '0' <= s[end] && s[end] <= '9' {
		end++
	}
	return end, from < end && end-from <= 20 && s[from] != '0'
}

// @ ensures res ==> SnapshotNameSpec(s, dash)
// @ decreases
func snapshotName(s string) (res bool /*@, ghost dash int @*/) {
	if len(s) <= len(snapshotPrefix) || s[:len(snapshotPrefix)] != snapshotPrefix {
		return false /*@, 0 @*/
	}
	middle, ok := number(s, len(snapshotPrefix))
	if !ok || middle == len(s) || s[middle] != '-' {
		return false /*@, middle @*/
	}
	end, ok := number(s, middle+1)
	return ok && end == len(s) /*@, middle @*/
}

// SnapshotName reports whether a backup run made the name: only then may a
// snapshot be destroyed without an entry in the state of the run.
//
// @ ensures res ==> exists dash int :: { s[dash] } SnapshotNameSpec(s, dash)
// @ decreases
func SnapshotName(s string) (res bool) {
	// @ ghost var dash int
	res /*@, dash @*/ = snapshotName(s)
	return res
}

// OwnSnapshot reads a line of zfs list: the name of a snapshot of exactly this
// dataset that a backup run made. A bookmark, a snapshot of a child dataset and
// a name of another program are refused.
//
// @ ensures ok ==> len(reference) == len(dataset)+1+len(name) && reference[:len(dataset)] == dataset
// @ ensures ok ==> reference[len(dataset)] == '@' && reference[len(dataset)+1:] == name
// @ ensures ok ==> exists dash int :: { name[dash] } SnapshotNameSpec(name, dash)
// @ ensures !ok ==> name == ""
// @ decreases
func OwnSnapshot(reference, dataset string) (name string, ok bool) {
	at := len(dataset)
	if len(reference) <= at || reference[:at] != dataset || reference[at] != '@' {
		return "", false
	}
	name = reference[at+1:]
	if !SnapshotName(name) {
		return "", false
	}
	return name, true
}
