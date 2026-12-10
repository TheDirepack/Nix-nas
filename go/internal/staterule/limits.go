package staterule

// Configured limits must fall in these ranges. The upper bounds keep every
// sum and product below in int64, and every retention in time.Duration.
const (
	MaxArchiveMembers = 1 << 20
	MaxArchiveBytes   = 1 << 44
	MaxMetadataBytes  = 1 << 20
	MaxRetainCount    = 1 << 16
	MaxRetainSeconds  = 10 * 365 * 24 * 60 * 60
	MinOutputBytes    = 4096
	MaxOutputBytes    = 1 << 30
	headerAllowance   = 1024
	trailerAllowance  = 1 << 20
)

// InRange reports lo <= v <= hi.
//
// @ ensures res == (lo <= v && v <= hi)
// @ decreases
func InRange(v, lo, hi int64) (res bool) { return lo <= v && v <= hi }

// StreamLimit bounds the decompressed tar stream of a bundle: the member
// bytes, a header and twice the PAX allowance per member, and the end blocks.
//
// @ requires 1 <= members && members <= MaxArchiveMembers
// @ requires 1 <= bytes && bytes <= MaxArchiveBytes
// @ requires 0 <= metadata && metadata <= MaxMetadataBytes
// @ ensures bytes < res && res <= MaxArchiveBytes + MaxArchiveMembers*(headerAllowance+2*MaxMetadataBytes) + trailerAllowance
// @ decreases
func StreamLimit(members, bytes, metadata int64) (res int64) {
	perMember := headerAllowance + 2*metadata
	// @ assert members*perMember <= MaxArchiveMembers*(headerAllowance+2*MaxMetadataBytes)
	// @ assert MaxArchiveBytes+MaxArchiveMembers*(headerAllowance+2*MaxMetadataBytes)+trailerAllowance <= 9223372036854775807
	return bytes + members*perMember + trailerAllowance
}

// Admit adds a member of size bytes to the running total of a bundle. A
// negative size, or one that takes the total past limit, is refused.
//
// @ requires 0 <= total && total <= limit
// @ ensures ok == (0 <= size && size <= limit-total)
// @ ensures ok ==> res == total+size && res <= limit
// @ ensures !ok ==> res == total
// @ decreases
func Admit(total, size, limit int64) (res int64, ok bool) {
	if size < 0 || size > limit-total {
		return total, false
	}
	return total + size, true
}

// RestoreSpace is the free space a restore needs below the rollback root:
// the expanded payload plus three copies of the compressed bundle, at least
// floor. It saturates instead of wrapping for an oversized bundle file.
//
// @ requires 0 <= expanded && expanded <= MaxArchiveBytes && 0 <= floor && floor <= MaxArchiveBytes
// @ ensures res >= floor && res >= expanded
// @ ensures 0 <= bundle && bundle <= MaxArchiveBytes && floor <= expanded+3*bundle ==> res == expanded+3*bundle
// @ ensures bundle > MaxArchiveBytes ==> res == 9223372036854775807
// @ decreases
func RestoreSpace(expanded, bundle, floor int64) (res int64) {
	if bundle > MaxArchiveBytes {
		return 9223372036854775807
	}
	if bundle < 0 {
		bundle = 0
	}
	// @ assert expanded+3*bundle <= 4*MaxArchiveBytes && 4*MaxArchiveBytes <= 9223372036854775807
	if res = expanded + 3*bundle; res < floor {
		res = floor
	}
	return res
}

// Blocks is the number of blockSize blocks that hold required bytes.
//
// @ requires 0 < blockSize && 0 <= required
// @ ensures 0 <= res && res*blockSize >= required && (res > 0 ==> (res-1)*blockSize < required)
// @ decreases
func Blocks(required, blockSize int64) (res int64) {
	if required == 0 {
		return 0
	}
	res = 1 + (required-1)/blockSize
	// @ assert (required-1)/blockSize*blockSize <= required-1 && required-1 < ((required-1)/blockSize+1)*blockSize
	return res
}
