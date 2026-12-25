// +gobra

package backuprule

// Evidence answers one question about the backup. The zero value is Unknown, so
// that an answer nobody gave never reads as good.
type Evidence int

const (
	Unknown Evidence = iota
	No
	Yes
)

// Configured says whether a repository is named that Restic can use.
//
// @ ensures res == Yes ==> enabled && l != Invalid && l != Unavailable
// @ ensures !enabled ==> res == No
// @ ensures enabled && l == Unavailable ==> res == Unknown
// @ decreases
func Configured(enabled bool, l Location) (res Evidence) {
	switch {
	case !enabled || l == Invalid:
		return No
	case l == Unavailable:
		return Unknown
	}
	return Yes
}

// Successful says how the last run ended. recorded means that a result exists
// for the current destination, pending that a later run has no result.
//
// @ ensures res == Yes ==> recorded && !pending && success
// @ ensures res == No ==> recorded && !pending && !success
// @ ensures pending || !recorded ==> res == Unknown
// @ decreases
func Successful(recorded, pending, success bool) (res Evidence) {
	switch {
	case pending || !recorded:
		return Unknown
	case success:
		return Yes
	}
	return No
}

// Current says whether the last run is a recent copy. timeKnown is false for a
// finish time that is missing or in the future.
//
// @ ensures res == Yes ==> run == Yes && timeKnown && recent
// @ ensures run != Yes ==> res == run
// @ ensures run == Yes && !timeKnown ==> res == Unknown
// @ decreases
func Current(run Evidence, timeKnown, recent bool) (res Evidence) {
	switch {
	case run != Yes:
		return run
	case !timeKnown:
		return Unknown
	case recent:
		return Yes
	}
	return No
}

// OffAppliance says whether the repository survives the loss of the pool and
// of the boot disk.
//
// @ ensures res == Yes ==> l == Network || l == OffPool
// @ ensures l == SamePool || l == SystemDisk || l == ThisHost || l == Volatile ==> res == No
// @ ensures l == Unavailable || l == Unverified ==> res == Unknown
// @ decreases
func OffAppliance(l Location) (res Evidence) {
	switch {
	case Independent(l):
		return Yes
	case l == Unavailable || l == Unverified:
		return Unknown
	}
	return No
}

// Either is Yes when one answer is, and No only when both are.
//
// @ ensures res == Yes ==> a == Yes || b == Yes
// @ ensures res == No ==> a == No && b == No
// @ decreases
func Either(a, b Evidence) (res Evidence) {
	switch {
	case a == Yes || b == Yes:
		return Yes
	case a == No && b == No:
		return No
	}
	return Unknown
}

// Both is Yes only when both answers are, and No when one is.
//
// @ ensures res == Yes ==> a == Yes && b == Yes
// @ ensures a == No || b == No ==> res == No
// @ ensures res == No ==> a == No || b == No
// @ decreases
func Both(a, b Evidence) (res Evidence) {
	switch {
	case a == No || b == No:
		return No
	case a == Yes && b == Yes:
		return Yes
	}
	return Unknown
}
