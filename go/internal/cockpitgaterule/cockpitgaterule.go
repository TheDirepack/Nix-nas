// Package cockpitgaterule decides who may use the root session of Cockpit: the
// holder of an accepted access token whose account is active, is a member of the
// administrator group and has a live browser session. An answer that Authentik
// did not give admits nobody. Every function is pure over facts that
// internal/cockpitgate read from Authentik, and is verified with Gobra.
package cockpitgaterule

// Verdict is an answer about one sign-in.
type Verdict int

const (
	// Unknown means that Authentik gave no usable answer.
	Unknown Verdict = iota
	Admin
	Refused
)

// The statuses that decide about an access token.
const (
	statusOK           = 200
	statusUnauthorized = 401
	statusForbidden    = 403
)

// Both holds an administrator only when both answers do. A refusal counts also
// beside an answer that is missing.
//
// @ ensures (res == Admin) == (a == Admin && b == Admin)
// @ ensures a == Refused || b == Refused ==> res == Refused
// @ decreases
func Both(a, b Verdict) (res Verdict) {
	switch {
	case a == Admin && b == Admin:
		return Admin
	case a == Refused || b == Refused:
		return Refused
	case a == Unknown || b == Unknown:
		return Unknown
	}
	return Refused
}

// Member reports whether one group is exactly the administrator group.
//
// @ preserves forall j int :: { &groups[j] } 0 <= j && j < len(groups) ==> acc(&groups[j], 1/2)
// @ ensures res ==> 0 <= at && at < len(groups) && groups[at] == admin
// @ ensures !res ==> forall j int :: { groups[j] } 0 <= j && j < len(groups) ==> groups[j] != admin
// @ decreases
func Member(groups []string, admin string) (res bool /*@, ghost at int @*/) {
	// @ invariant 0 <= i && i <= len(groups)
	// @ invariant forall j int :: { &groups[j] } 0 <= j && j < len(groups) ==> acc(&groups[j], 1/2)
	// @ invariant forall j int :: { groups[j] } 0 <= j && j < i ==> groups[j] != admin
	// @ decreases len(groups) - i
	for i := 0; i < len(groups); i++ {
		if groups[i] == admin {
			return true /*@, i @*/
		}
	}
	return false /*@, 0 @*/
}

// AccessToken reads the answer to an access token. Only a refusal of the token itself
// and a token of someone else say something about the user.
//
// @ ensures res == Admin ==> status == statusOK && sameUser && member
// @ ensures res == Refused ==> status == statusUnauthorized || status == statusForbidden || (status == statusOK && !(sameUser && member))
// @ ensures status == statusOK && sameUser && member ==> res == Admin
// @ decreases
func AccessToken(status int, sameUser, member bool) (res Verdict) {
	switch {
	case status == statusUnauthorized || status == statusForbidden:
		return Refused
	case status != statusOK:
		return Unknown
	case !sameUser || !member:
		return Refused
	}
	return Admin
}

// Account reads the search for active administrators of this name: found is
// their number, and sameUser that the first one is the user.
//
// @ ensures (res == Unknown) == !answered
// @ ensures (res == Admin) == (answered && found == 1 && sameUser)
// @ decreases
func Account(answered bool, found int, sameUser bool) (res Verdict) {
	if !answered {
		return Unknown
	}
	if found != 1 || !sameUser {
		return Refused
	}
	return Admin
}

// Sessions compares the browser sessions of a sign-in with the current ones.
// present says that a session still exists, and ended that its time was over. A
// session that went before its time was signed out. Authentik does not say which
// session carries the sign-in, so every sign-out of the user counts.
//
// @ requires len(present) == len(ended)
// @ preserves forall j int :: { &present[j] } 0 <= j && j < len(present) ==> acc(&present[j], 1/2)
// @ preserves forall j int :: { &ended[j] } 0 <= j && j < len(ended) ==> acc(&ended[j], 1/2)
// @ ensures res == Admin || res == Refused
// @ ensures res == Admin ==> 0 <= live && live < len(present) && present[live]
// @ ensures res == Admin ==> forall j int :: { present[j] } 0 <= j && j < len(present) ==> present[j] || ended[j]
// @ decreases
func Sessions(present, ended []bool) (res Verdict /*@, ghost live int @*/) {
	res = Refused
	// @ invariant 0 <= i && i <= len(present) && len(present) == len(ended)
	// @ invariant forall j int :: { &present[j] } 0 <= j && j < len(present) ==> acc(&present[j], 1/2)
	// @ invariant forall j int :: { &ended[j] } 0 <= j && j < len(ended) ==> acc(&ended[j], 1/2)
	// @ invariant res == Admin || res == Refused
	// @ invariant res == Admin ==> 0 <= live && live < i && present[live]
	// @ invariant forall j int :: { present[j] } 0 <= j && j < i ==> present[j] || ended[j]
	// @ decreases len(present) - i
	for i := 0; i < len(present); i++ {
		if present[i] {
			res = Admin
			// @ live = i
		} else if !ended[i] {
			return Refused /*@, 0 @*/
		}
	}
	return res /*@, live @*/
}

// Decide says whether a sign-in may use Cockpit after a check. open says that it
// could before, and sinceAdmitted how long ago Authentik last confirmed it. An
// outage keeps only what was open, and only for the grace. settled says that the
// answer may be shared until the next check.
//
// @ ensures res ==> verdict == Admin || (verdict == Unknown && open && sinceAdmitted < grace)
// @ ensures verdict == Admin ==> res
// @ ensures settled == (verdict != Unknown || open)
// @ decreases
func Decide(open bool, verdict Verdict, sinceAdmitted, grace int64) (res, settled bool) {
	switch {
	case verdict == Admin:
		return true, true
	case verdict == Unknown:
		return open && sinceAdmitted < grace, open
	}
	return false, true
}
