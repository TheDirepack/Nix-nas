// Package restorerule decides whether restored application data belongs to the
// version that will use it, and which data is in use after a restore.
package restorerule

// Match says whether application data belongs to the version that will use it.
// The zero value proves nothing.
type Match int

const (
	MatchUnproven Match = iota
	MatchSame
	MatchDiffers
)

// SameBuild compares the image that wrote the data with the image that will
// read it. A name such as "app:latest" stands for different builds over time,
// so equal names prove nothing unless both builds are known or the name holds a
// digest (pinned).
//
// @ ensures res == MatchSame ==> recorded != "" && current != "" && ((recordedID != "" && recordedID == currentID) || (pinned && recorded == current))
// @ ensures recordedID != "" && currentID != "" && recordedID != currentID ==> res != MatchSame
// @ ensures recorded != "" && current != "" && recorded != current && recordedID != currentID ==> res == MatchDiffers
// @ decreases
func SameBuild(recorded, recordedID, current, currentID string, pinned bool) (res Match) {
	switch {
	case recorded == "" || current == "":
		return MatchUnproven
	case recordedID != "" && currentID != "":
		if recordedID == currentID {
			return MatchSame
		}
		return MatchDiffers
	case recorded != current:
		return MatchDiffers
	case pinned:
		return MatchSame
	}
	return MatchUnproven
}

// BothMatch joins the answers for two containers that write the same data.
//
// @ ensures res == MatchSame ==> a == MatchSame && b == MatchSame
// @ ensures a == MatchDiffers || b == MatchDiffers ==> res == MatchDiffers
// @ decreases
func BothMatch(a, b Match) (res Match) {
	switch {
	case a == MatchDiffers || b == MatchDiffers:
		return MatchDiffers
	case a == MatchSame && b == MatchSame:
		return MatchSame
	}
	return MatchUnproven
}

// ReplaceData decides whether a restore may put the data in use. The operator
// accepts data of another or an unknown version explicitly.
//
// @ ensures res == (origin == MatchSame || accepted)
// @ decreases
func ReplaceData(origin Match, accepted bool) (res bool) {
	return origin == MatchSame || accepted
}

// DataUse says which data an application uses after a restore that ended or
// was interrupted.
type DataUse int

const (
	// DataUnclear: the desired state names neither place, or a copy that was
	// never completed. Somebody changed it by hand.
	DataUnclear DataUse = iota
	DataPrevious
	DataRestored
)

// DataInUse decides from the places that the desired and the applied state name.
// A restore copies to a new place and then changes the desired state in one
// step, so the application uses either the previous data or a complete copy.
// settled means that the running state agrees. drop allows the removal of an
// incomplete copy, which neither state names then. An application may have
// written to a complete one before somebody went back to the previous data.
//
// @ requires previous != restored
// @ ensures use == DataPrevious ==> desired == previous
// @ ensures use == DataRestored ==> desired == restored && complete
// @ ensures desired == previous ==> use == DataPrevious
// @ ensures desired == restored && complete ==> use == DataRestored
// @ ensures settled ==> use != DataUnclear && applied == desired
// @ ensures drop ==> !complete && desired != restored && applied != restored && settled
// @ decreases
func DataInUse(desired, applied, previous, restored string, complete bool) (use DataUse, settled, drop bool) {
	switch {
	case desired == previous:
		use = DataPrevious
	case desired == restored && complete:
		use = DataRestored
	default:
		return DataUnclear, false, false
	}
	settled = applied == desired
	return use, settled, settled && use == DataPrevious && !complete
}
