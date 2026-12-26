// Package agentrule decides what an agent, a program that manages the NAS over
// MCP, may do. An administrator sets the limits of each agent; no agent can
// change them.
package agentrule

import "github.com/TheDirepack/Nix-nas/go/internal/routerule"

// Mode is the most that an agent may do with any tool.
type Mode int

const (
	ModeRead Mode = iota
	// ModePreview also permits tools that check a change without making it.
	ModePreview
	ModeApply
)

// Effect is what a tool does. The zero value is the strictest one.
type Effect int

const (
	Changes Effect = iota
	Previews
	Reads
)

// Permits reports whether a mode allows an effect.
//
// @ ensures res == (effect == Reads || (effect == Previews && mode != ModeRead) || mode == ModeApply)
// @ ensures res && effect == Changes ==> mode == ModeApply
// @ decreases
// @ pure
func Permits(mode Mode, effect Effect) (res bool) {
	return effect == Reads || (effect == Previews && mode != ModeRead) || mode == ModeApply
}

// Verdict is the answer to one call.
type Verdict int

const (
	Refused Verdict = iota
	// Wait means that a person has to approve this very call first.
	Wait
	Run
)

// Call holds the facts about one call. The zero value is refused.
type Call struct {
	Mode   Mode
	Effect Effect
	// Granted says that the agent has this tool, and InTarget that everything
	// the call names is among the targets of the agent.
	Granted, InTarget bool
	// InTime says that the agent may work at this hour and has calls left.
	InTime bool
	// Asks says that the call needs a person: the administrator wants it for
	// this tool, or the change gives an application more access.
	Asks bool
	// Approved says that a person approved this very call, and that no call has
	// used the approval yet.
	Approved bool
}

// Decide answers one call.
//
// @ ensures res != Refused ==> c.Granted && c.InTarget && c.InTime && Permits(c.Mode, c.Effect)
// @ ensures res == Run && c.Effect == Changes ==> c.Mode == ModeApply && (!c.Asks || c.Approved)
// @ ensures res == Run && c.Asks ==> c.Approved
// @ ensures res == Wait ==> c.Asks && !c.Approved
// @ decreases
func Decide(c Call) (res Verdict) {
	if !c.Granted || !c.InTarget || !c.InTime || !Permits(c.Mode, c.Effect) {
		return Refused
	}
	if c.Asks && !c.Approved {
		return Wait
	}
	return Run
}

// Answer is what a person said about a call that waits.
type Answer int

const (
	Open Answer = iota
	Approved
	Denied
)

// Spend reports whether a waiting call may run now. same says that the call is
// the one that the person saw. The caller removes the approval before the run.
//
// @ ensures res == (answer == Approved && same && now < expires)
// @ decreases
func Spend(answer Answer, same bool, now, expires int64) (res bool) {
	return answer == Approved && same && now < expires
}

// InHours reports whether an hour of the day is in the working time of an
// agent. A time that ends before it begins goes over midnight; equal ends are
// the whole day.
//
// @ ensures from == to ==> res
// @ ensures from < to ==> res == (from <= hour && hour < to)
// @ ensures from > to ==> res == (from <= hour || hour < to)
// @ decreases
func InHours(from, to, hour int) (res bool) {
	switch {
	case from == to:
		return true
	case from < to:
		return from <= hour && hour < to
	}
	return from <= hour || hour < to
}

// CockpitService is the name behind application.cockpit.admin, which opens the
// root session of the NAS.
const CockpitService = "cockpit"

const groupPrefix = "application."

// MayAssign returns the group of one capability of an application if an agent
// may ever give it to a person or take it away. Every group it returns belongs to one
// application, so it is no role of the NAS, and never to Cockpit.
//
// @ ensures ok ==> routerule.IDSpec(service) && routerule.IDSpec(capability) && service != CockpitService
// @ ensures ok ==> group == groupPrefix + service + "." + capability
// @ ensures !ok ==> group == ""
// @ decreases
func MayAssign(service, capability string) (group string, ok bool) {
	if service == CockpitService || !routerule.ValidID(service) || !routerule.ValidID(capability) {
		return "", false
	}
	return groupPrefix + service + "." + capability, true
}

// MayManage reports whether an agent may change an account: one of its targets
// that exists only for a person who is no administrator.
//
// @ ensures res == (inTarget && !reserved && !administrator)
// @ decreases
func MayManage(inTarget, reserved, administrator bool) (res bool) {
	return inTarget && !reserved && !administrator
}

// ClientName names the provider, the application and the client of an agent in
// Authentik. Applications have names with "v2-" or "sso-".
//
// @ ensures ok == routerule.IDSpec(agent)
// @ ensures ok ==> name == "nas-mcp-" + agent
// @ decreases
func ClientName(agent string) (name string, ok bool) {
	if !routerule.ValidID(agent) {
		return "", false
	}
	return "nas-mcp-" + agent, true
}

// ClientOwner returns the agent of a client and refuses every other name.
//
// @ ensures ok ==> routerule.IDSpec(agent) && len(name) > 8 && name[:8] == "nas-mcp-" && agent == name[8:]
// @ decreases
func ClientOwner(name string) (agent string, ok bool) {
	if len(name) <= 8 || name[:8] != "nas-mcp-" || !routerule.ValidID(name[8:]) {
		return "", false
	}
	return name[8:], true
}
