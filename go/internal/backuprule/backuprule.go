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
