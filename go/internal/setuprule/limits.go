package setuprule

// Upper bounds keep every duration far below the int64 nanosecond range.
const (
	MaxTimeoutSeconds = 7 * 24 * 60 * 60
	MaxRetainSeconds  = 10 * 365 * 24 * 60 * 60
	nanosecond        = 1000000000
)

// Clamp limits value to [minimum, maximum].
//
// @ requires minimum <= maximum
// @ ensures minimum <= res && res <= maximum
// @ ensures minimum <= value && value <= maximum ==> res == value
// @ decreases
func Clamp(value, minimum, maximum int64) (res int64) {
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}

// Expired reports whether an entry modified at modified is older than retain
// seconds at now. Zero keeps entries of any age, and a modification time in
// the future is never old.
//
// @ requires 0 <= now && 0 <= modified && 0 <= retain && retain <= MaxRetainSeconds
// @ ensures res == (retain > 0 && now - modified > retain * nanosecond)
// @ decreases
func Expired(now, modified, retain int64) (res bool) {
	// @ assert retain * nanosecond <= 9223372036854775807
	return retain > 0 && now > modified && now-modified > retain*nanosecond
}
