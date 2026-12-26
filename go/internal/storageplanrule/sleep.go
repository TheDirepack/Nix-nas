package storageplanrule

// Rest is what the daemon does with a disk in one round.
type Rest int

// A disk that must stay awake is not touched. One that is quiet for long enough
// is asked first, because only the disk knows its power mode and its self-test.
const (
	StayAwake Rest = iota
	AskDisk
	StaySleeping
)

// NextRest decides from what the kernel counted. quiet is the time in seconds
// without a read or a write.
//
// @ requires limit > 0
// @ ensures (res == AskDisk) == (rotating && !moved && !asleep && quiet >= limit)
// @ ensures (res == StaySleeping) == (rotating && !moved && asleep)
// @ decreases
func NextRest(rotating, asleep, moved bool, quiet, limit int) (res Rest) {
	switch {
	case !rotating || moved:
		return StayAwake
	case asleep:
		return StaySleeping
	case quiet >= limit:
		return AskDisk
	}
	return StayAwake
}

// MayStop decides from the answer of the disk. A disk with another protocol may
// not start again by itself, and a stop would break off a self-test.
//
// @ ensures res == (ata && known && !testing)
// @ decreases
func MayStop(ata, known, testing bool) (res bool) {
	return ata && known && !testing
}
