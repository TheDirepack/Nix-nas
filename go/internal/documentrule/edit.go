package documentrule

// EditFault is the first reason a change of the desired state is refused.
type EditFault int

const (
	EditOK EditFault = iota
	// EditUnnamed: the change does not say which state it was made from.
	EditUnnamed
	// EditConflict: the state changed since then.
	EditConflict
)

// Edit admits a change that was made from the current state. Only a desired
// state that does not exist needs no revision.
//
// @ ensures (res == EditOK) == (present ? (expected != "" && expected == current) : expected == "")
// @ decreases
func Edit(present bool, expected, current string) (res EditFault) {
	if expected == "" {
		if present {
			return EditUnnamed
		}
		return EditOK
	}
	if !present || expected != current {
		return EditConflict
	}
	return EditOK
}
