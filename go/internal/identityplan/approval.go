// Package identityplan is the only place that turns a decision about Authentik
// or Syncthing into a request that may be sent. Each approval is derived from
// one reading of the provider's state, is bound to the target it names, and
// is spent by the request it authorizes. Package identity cannot build an
// Approval, and its HTTP writers accept nothing else, so no mutating request
// exists without the decision that this package verifies with Gobra.
package identityplan

// Kind names the one request that an approval authorizes.
type Kind int

// Kinds. NoKind is the zero value and authorizes nothing.
const (
	NoKind Kind = iota
	CreateUser
	UpdateUser
	SetPassword
	DeleteUser
	CreateGroup
	SetSuperuser
	AddGroupUser
	CreateProvider
	UpdateProvider
	DeleteProvider
	CreateApplication
	UpdateApplication
	DeleteApplication
	UpdateOutpost
	CreateServiceAccount
	AddRoleUser
	CreateToken
	SetTokenKey
	PutFolder
	PutDevice
	DeleteFolder
	DeleteDevice
	Restart
)

// Refusal says why no approval was issued.
type Refusal int

// Refusals. A refused decision spends nothing.
const (
	Approved Refusal = iota
	Spent
	Reserved
	Invalid
	Role
	Exists
	NoOtherAdministrator
	Foreign
	NotDeletable
	Policy
	NotNeeded
)

// Read is one reading of live provider state. It approves at most one request,
// so the next request needs a new reading.
type Read struct {
	serial uint64
	spent  bool
}

// NewRead starts a reading. serial tells readings apart.
//
// @ ensures acc(r) && r.serial == serial && !r.spent
// @ decreases
func NewRead(serial uint64) (r *Read) { return &Read{serial: serial} }

// Serial identifies the reading.
//
// @ preserves acc(r, 1/2)
// @ ensures res == r.serial
// @ decreases
func (r *Read) Serial() (res uint64) { return r.serial }

// Target is what an approval authorizes. Its zero value authorizes nothing.
type Target struct {
	kind    Kind
	read    uint64
	subject string
	ref     string
	second  string
	flag    bool
}

// Kind is the authorized request.
//
// @ ensures res == t.kind
// @ decreases
func (t Target) Kind() (res Kind) { return t.kind }

// Read is the reading the approval was derived from.
//
// @ ensures res == t.read
// @ decreases
func (t Target) Read() (res uint64) { return t.read }

// Subject is the name the request is about.
//
// @ ensures res == t.subject
// @ decreases
func (t Target) Subject() (res string) { return t.subject }

// Ref is the key of the object the request changes.
//
// @ ensures res == t.ref
// @ decreases
func (t Target) Ref() (res string) { return t.ref }

// Second is the key of a related object, such as the user added to a group.
//
// @ ensures res == t.second
// @ decreases
func (t Target) Second() (res string) { return t.second }

// Flag is the decided boolean setting, such as the superuser flag of a group.
//
// @ ensures res == t.flag
// @ decreases
func (t Target) Flag() (res bool) { return t.flag }

// Approval is one approved request. Only the methods of Read build one, and a
// request spends it.
type Approval struct {
	target Target
	used   bool
}

// Take spends the approval for a request of the given kind. It fails for a nil
// or spent approval and for another kind, and then changes nothing.
//
// @ requires a != nil ==> acc(a)
// @ ensures a != nil ==> acc(a)
// @ ensures ok ==> a != nil && !old(a.used) && a.used && old(a.target.kind) == kind && t == old(a.target)
// @ ensures !ok && a != nil ==> a.used == old(a.used)
// @ ensures !ok ==> t == Target{}
// @ decreases
func (a *Approval) Take(kind Kind) (t Target, ok bool) {
	if a == nil || a.used || a.target.kind != kind || kind == NoKind {
		return Target{}, false
	}
	a.used = true
	return a.target, true
}

// grant spends the reading on an approval.
//
// @ requires acc(r)
// @ ensures acc(r) && r.serial == old(r.serial)
// @ ensures (ap == nil) == old(r.spent)
// @ ensures ap == nil ==> r.spent && refusal == Spent
// @ ensures ap != nil ==> !old(r.spent) && r.spent && refusal == Approved
// @ ensures ap != nil ==> acc(ap) && !ap.used && ap.target == Target{kind: kind, read: r.serial, subject: subject, ref: ref, second: second, flag: flag}
// @ decreases
func (r *Read) grant(kind Kind, subject, ref, second string, flag bool) (ap *Approval, refusal Refusal) {
	if r.spent {
		return nil, Spent
	}
	r.spent = true
	return &Approval{target: Target{kind: kind, read: r.serial, subject: subject, ref: ref, second: second, flag: flag}}, Approved
}
