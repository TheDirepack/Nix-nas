package identityrule

// The rules of the gate decide who may use the root session of Cockpit: the
// holder of an accepted access token whose account is active, is a member of the
// administrator group and has a live browser session. An answer that Authentik
// did not give admits nobody. internal/cockpitgate reads the facts from
// Authentik.

// CockpitVerdict is an answer about one sign-in.
type CockpitVerdict int

const (
	// CockpitUnknown means that Authentik gave no usable answer.
	CockpitUnknown CockpitVerdict = iota
	CockpitAdmin
	CockpitRefused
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
// @ ensures (res == CockpitAdmin) == (a == CockpitAdmin && b == CockpitAdmin)
// @ ensures a == CockpitRefused || b == CockpitRefused ==> res == CockpitRefused
// @ decreases
func Both(a, b CockpitVerdict) (res CockpitVerdict) {
	switch {
	case a == CockpitAdmin && b == CockpitAdmin:
		return CockpitAdmin
	case a == CockpitRefused || b == CockpitRefused:
		return CockpitRefused
	}
	return CockpitUnknown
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
// @ ensures res == CockpitAdmin ==> status == statusOK && sameUser && member
// @ ensures res == CockpitRefused ==> status == statusUnauthorized || status == statusForbidden || (status == statusOK && !(sameUser && member))
// @ ensures status == statusOK && sameUser && member ==> res == CockpitAdmin
// @ decreases
func AccessToken(status int, sameUser, member bool) (res CockpitVerdict) {
	switch {
	case status == statusUnauthorized || status == statusForbidden:
		return CockpitRefused
	case status != statusOK:
		return CockpitUnknown
	case !sameUser || !member:
		return CockpitRefused
	}
	return CockpitAdmin
}

// Account reads the search for active administrators of this name: found is
// their number, and sameUser that the first one is the user.
//
// @ ensures (res == CockpitUnknown) == !answered
// @ ensures (res == CockpitAdmin) == (answered && found == 1 && sameUser)
// @ decreases
func Account(answered bool, found int, sameUser bool) (res CockpitVerdict) {
	if !answered {
		return CockpitUnknown
	}
	if found != 1 || !sameUser {
		return CockpitRefused
	}
	return CockpitAdmin
}

// Sessions compares the browser sessions of a sign-in with the current ones.
// present says that a session still exists, and ended that its time was over. A
// session that went before its time was signed out. Authentik does not say which
// session carries the sign-in, so every sign-out of the user counts.
//
// @ requires len(present) == len(ended)
// @ preserves forall j int :: { &present[j] } 0 <= j && j < len(present) ==> acc(&present[j], 1/2)
// @ preserves forall j int :: { &ended[j] } 0 <= j && j < len(ended) ==> acc(&ended[j], 1/2)
// @ ensures res == CockpitAdmin || res == CockpitRefused
// @ ensures res == CockpitAdmin ==> 0 <= live && live < len(present) && present[live]
// @ ensures res == CockpitAdmin ==> forall j int :: { present[j] } 0 <= j && j < len(present) ==> present[j] || ended[j]
// @ decreases
func Sessions(present, ended []bool) (res CockpitVerdict /*@, ghost live int @*/) {
	res = CockpitRefused
	// @ invariant 0 <= i && i <= len(present) && len(present) == len(ended)
	// @ invariant forall j int :: { &present[j] } 0 <= j && j < len(present) ==> acc(&present[j], 1/2)
	// @ invariant forall j int :: { &ended[j] } 0 <= j && j < len(ended) ==> acc(&ended[j], 1/2)
	// @ invariant res == CockpitAdmin || res == CockpitRefused
	// @ invariant res == CockpitAdmin ==> 0 <= live && live < i && present[live]
	// @ invariant forall j int :: { present[j] } 0 <= j && j < i ==> present[j] || ended[j]
	// @ decreases len(present) - i
	for i := 0; i < len(present); i++ {
		if present[i] {
			res = CockpitAdmin
			// @ live = i
		} else if !ended[i] {
			return CockpitRefused /*@, 0 @*/
		}
	}
	return res /*@, live @*/
}

// DecideCockpit says whether a sign-in may use Cockpit after a check. open says that it
// could before, and sinceAdmitted how long ago Authentik last confirmed it. An
// outage keeps only what was open, and only for the grace. settled says that the
// answer may be shared until the next check.
//
// @ ensures res ==> verdict == CockpitAdmin || (verdict == CockpitUnknown && open && sinceAdmitted < grace)
// @ ensures verdict == CockpitAdmin ==> res
// @ ensures settled == (verdict != CockpitUnknown || open)
// @ decreases
func DecideCockpit(open bool, verdict CockpitVerdict, sinceAdmitted, grace int64) (res, settled bool) {
	switch {
	case verdict == CockpitAdmin:
		return true, true
	case verdict == CockpitUnknown:
		return open && sinceAdmitted < grace, open
	}
	return false, true
}
