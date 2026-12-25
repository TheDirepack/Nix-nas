package workloadrule

import "github.com/TheDirepack/Nix-nas/go/internal/claimrule"

// ConnectFault is the first reason a connection to an interface of another
// application is refused.
type ConnectFault int

const (
	ConnectOK ConnectFault = iota
	ConnectSelf
	ConnectDuplicate
	ConnectUnknown
	ConnectInterface
	ConnectDisabled
)

/*@
ghost
requires acc(earlier, 1/2)
decreases
pure func ConnectSpec(id, target, name string, earlier []string, known, declared, enabled, targetEnabled bool) ConnectFault {
	return target == id ? ConnectSelf :
		claimrule.ContainsSpec(earlier, name) ? ConnectDuplicate :
		!known ? ConnectUnknown :
		!declared ? ConnectInterface :
		(enabled && !targetEnabled) ? ConnectDisabled :
		ConnectOK
}
@*/

// Connect checks one connection of the application id. name is the interface of
// the target together with the container that uses it, earlier holds the names
// before it, and declared reports whether the target offers the interface.
//
// @ requires acc(earlier, 1/2)
// @ ensures acc(earlier, 1/2)
// @ ensures res == ConnectSpec(id, target, name, earlier, known, declared, enabled, targetEnabled)
// @ ensures res == ConnectOK ==> target != id && known && declared && (!enabled || targetEnabled)
// @ decreases
func Connect(id, target, name string, earlier []string, known, declared, enabled, targetEnabled bool) (res ConnectFault) {
	if target == id {
		return ConnectSelf
	}
	if claimrule.Contains(earlier, name) {
		return ConnectDuplicate
	}
	if !known {
		return ConnectUnknown
	}
	if !declared {
		return ConnectInterface
	}
	if enabled && !targetEnabled {
		return ConnectDisabled
	}
	return ConnectOK
}

// Flow lets the endpoint From open connections to one port of the endpoint To.
type Flow struct {
	From, To, Protocol string
	Port               int
}

// Connection is a declared flow. Enabled is false while the application that
// asks for it is off.
type Connection struct {
	Flow    Flow
	Enabled bool
}

// Flows returns what the firewall opens between applications: every enabled
// connection and nothing else, so the reverse of a flow is open only if it is
// declared too. The ghost results say which connection a flow comes from, and
// which flow a connection has become.
//
// @ requires acc(declared, 1/2)
// @ ensures acc(declared, 1/2) && acc(open)
// @ ensures len(source) == len(open) && len(place) == len(declared)
// @ ensures forall i int :: { source[i] } 0 <= i && i < len(open) ==> 0 <= source[i] && source[i] < len(declared) && declared[source[i]].Enabled && open[i] == declared[source[i]].Flow
// @ ensures forall j int :: { place[j] } 0 <= j && j < len(declared) && declared[j].Enabled ==> 0 <= place[j] && place[j] < len(open) && open[place[j]] == declared[j].Flow
// @ decreases
func Flows(declared []Connection) (open []Flow /*@, ghost source seq[int], ghost place seq[int] @*/) {
	// @ invariant acc(declared, 1/2) && acc(open)
	// @ invariant 0 <= n && n <= len(declared) && len(source) == len(open) && len(place) == n
	// @ invariant forall i int :: { source[i] } 0 <= i && i < len(open) ==> 0 <= source[i] && source[i] < n && declared[source[i]].Enabled && open[i] == declared[source[i]].Flow
	// @ invariant forall j int :: { place[j] } 0 <= j && j < n && declared[j].Enabled ==> 0 <= place[j] && place[j] < len(open) && open[place[j]] == declared[j].Flow
	// @ decreases len(declared) - n
	for n := 0; n < len(declared); n++ {
		// @ place = place ++ seq[int]{len(open)}
		if declared[n].Enabled {
			open = append( /*@ perm(1/2), @*/ open, declared[n].Flow)
			// @ source = source ++ seq[int]{n}
		}
	}
	return open /*@, source, place @*/
}
