// Package grantrule decides what one application may do with others. An
// administrator grants it in the desired state; an application never can.
package grantrule

// Action is what an application asks to do with an application that exists.
type Action int

const (
	Inspect Action = iota
	Start
	Stop
	Restart
	Update
)

// Answer to a request for an application that exists.
type Answer int

const (
	Allowed Answer = iota
	// Hidden does not tell whether the application exists.
	Hidden
	// Refused belongs to an application that the caller may see.
	Refused
)

// Owns reports whether the caller created the application. It looks at the
// direct creator only: what a creation creates belongs to the creation.
//
// @ ensures res == (creator != "" && creator == caller)
// @ decreases
func Owns(caller, creator string) (res bool) {
	return creator != "" && creator == caller
}

// Manage answers a request. Only the owner may change, stop or restart an
// application; a usage grant opens inspect and start, and nothing else.
//
// @ ensures res == Allowed ==> known
// @ ensures res == Allowed ==> owned || (action == Inspect && mayInspect) || (action == Start && mayStart)
// @ ensures known && owned ==> res == Allowed
// @ ensures known && !owned && !mayInspect && !mayStart ==> res == Hidden
// @ ensures !known ==> res == Hidden
// @ decreases
func Manage(action Action, known, owned, mayInspect, mayStart bool) (res Answer) {
	if !known || (!owned && !mayInspect && !mayStart) {
		return Hidden
	}
	if owned || (action == Inspect && mayInspect) || (action == Start && mayStart) {
		return Allowed
	}
	return Refused
}

// Creation is the answer to a request for a new application.
type Creation int

const (
	CreateNew Creation = iota
	// CreateExisting belongs to a repeated request: nothing new is made.
	CreateExisting
	CreateNotGranted
	// CreateTaken means that the ID belongs to another application.
	CreateTaken
	// CreateClaimed means that applications name the ID as their creator. It
	// belonged to an application that is gone, and the new one would inherit them.
	CreateClaimed
	CreateFull
)

// Create decides about a new application. mine reports whether the ID belongs to
// an application that the caller created from the same template.
//
// @ ensures res == CreateNew ==> granted && !taken && !claimed && count < limit
// @ ensures res == CreateExisting ==> granted && taken && mine
// @ ensures !granted ==> res == CreateNotGranted
// @ ensures granted && taken && mine ==> res == CreateExisting
// @ decreases
func Create(granted, taken, mine, claimed bool, count, limit int) (res Creation) {
	if !granted {
		return CreateNotGranted
	}
	if taken {
		if mine {
			return CreateExisting
		}
		return CreateTaken
	}
	if claimed {
		return CreateClaimed
	}
	if count >= limit {
		return CreateFull
	}
	return CreateNew
}

// Within reports whether a creator may set a limit of its application to wanted.
// The template is the ceiling; where it has none, every limit is stricter.
//
// @ ensures res ==> wanted > 0
// @ ensures res && limited ==> wanted <= ceiling
// @ decreases
func Within(limited bool, ceiling, wanted int64) (res bool) {
	return wanted > 0 && (!limited || wanted <= ceiling)
}
