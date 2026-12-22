// +gobra

// @ dup pkgInvariant errJobID != nil && errPlanDigest != nil && errCapability != nil && errServiceID != nil && errActionName != nil && errServiceMode != nil && errDevices != nil && errSourceOperation != nil && errUpdateOperation != nil && errNoteMissing != nil && errNote != nil

package cockpitapi

import (
	"errors"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Identifiers are distinct validated types so a job, a plan digest, a
// capability and a service name can never be exchanged by accident.

var (
	errJobID       = errors.New("Invalid first-start job identifier")
	errPlanDigest  = errors.New("Invalid first-start plan digest")
	errCapability  = errors.New("Invalid setup capability")
	errServiceID   = errors.New("Invalid Managed Services V2 service identifier")
	errActionName  = errors.New("Unknown action: invalid V2 job identifier")
	errServiceMode = errors.New("Invalid service mode")

	errSourceOperation = errors.New("Unsupported source-control operation")
	errUpdateOperation = errors.New("Unsupported update operation")
	errNoteMissing     = errors.New("note is required")
	errNote            = errors.New("note must be a string no longer than 2048 characters")
)

// JobID names one first-start worker run: 24 lowercase hex digits.
type JobID struct{ s string }

// NewJobID validates a first-start worker identifier.
//
// @ ensures (err == nil) == inputrule.ExactSpec(s, inputrule.LowerHex, 24)
// @ ensures err == nil ==> res.String() == s
// @ decreases
func NewJobID(s string) (res JobID, err error) {
	// @ openDupPkgInv
	if !inputrule.Exact(s, inputrule.LowerHex, 24) {
		return JobID{}, errJobID
	}
	return JobID{s}, nil
}

// String returns the job identifier.
//
// @ pure
// @ decreases
func (j JobID) String() string { return j.s }

// PlanDigest is the SHA-256 digest of a reviewed first-start plan.
type PlanDigest struct{ s string }

// NewPlanDigest validates the encoded SHA-256 plan digest.
//
// @ ensures (err == nil) == inputrule.ExactSpec(s, inputrule.LowerHex, 64)
// @ ensures err == nil ==> res.String() == s
// @ decreases
func NewPlanDigest(s string) (res PlanDigest, err error) {
	// @ openDupPkgInv
	if !inputrule.Exact(s, inputrule.LowerHex, 64) {
		return PlanDigest{}, errPlanDigest
	}
	return PlanDigest{s}, nil
}

// String returns the encoded plan digest.
//
// @ pure
// @ decreases
func (d PlanDigest) String() string { return d.s }

// Capability is the bearer token for setup job polling and reboot: 48 hex digits.
type Capability struct{ s string }

// NewCapability validates an encoded setup capability.
//
// @ ensures (err == nil) == inputrule.ExactSpec(s, inputrule.LowerHex, 48)
// @ ensures err == nil ==> res.String() == s
// @ decreases
func NewCapability(s string) (res Capability, err error) {
	// @ openDupPkgInv
	if !inputrule.Exact(s, inputrule.LowerHex, 48) {
		return Capability{}, errCapability
	}
	return Capability{s}, nil
}

// String returns the encoded setup capability.
//
// @ pure
// @ decreases
func (c Capability) String() string { return c.s }

// ServiceID is a Managed Services V2 identifier: [a-z][a-z0-9-]{0,63}.
type ServiceID struct{ s string }

// NewServiceID validates a Managed Services V2 identifier.
//
// @ ensures (err == nil) == routerule.IDSpec(s)
// @ ensures err == nil ==> res.String() == s
// @ decreases
func NewServiceID(s string) (res ServiceID, err error) {
	// @ openDupPkgInv
	if !routerule.ValidID(s) {
		return ServiceID{}, errServiceID
	}
	return ServiceID{s}, nil
}

// String returns the service identifier.
//
// @ pure
// @ decreases
func (s ServiceID) String() string { return s.s }

const protectedRestartName = "protected-restart"

// ActionName is protected-restart or a V2 job identifier.
type ActionName struct{ s string }

// NewActionName validates the name of a protected action.
//
// @ ensures (err == nil) == (s == protectedRestartName || routerule.IDSpec(s))
// @ ensures err == nil ==> res.String() == s
// @ decreases
func NewActionName(s string) (res ActionName, err error) {
	// @ openDupPkgInv
	if s == protectedRestartName {
		return ActionName{s}, nil
	}
	if !routerule.ValidID(s) {
		return ActionName{}, errActionName
	}
	return ActionName{s}, nil
}

// String returns the action name.
//
// @ pure
// @ decreases
func (n ActionName) String() string {
	return n.s
}

// ServiceMode is a Managed Services V2 policy mode.
type ServiceMode struct{ s string }

// NewServiceMode validates a Managed Services V2 policy mode.
//
// @ ensures err == nil ==> res.String() == "off" || res.String() == "on-demand" || res.String() == "always"
// @ decreases
func NewServiceMode(s string) (res ServiceMode, err error) {
	// @ openDupPkgInv
	if s != "off" && s != "on-demand" && s != "always" {
		return ServiceMode{}, errServiceMode
	}
	return ServiceMode{s}, nil
}

// String returns the policy mode.
//
// @ pure
// @ decreases
func (m ServiceMode) String() string { return m.s }

// SourceOperation is a read-only inspection of the configuration repository.
type SourceOperation struct{ s string }

// NewSourceOperation admits the three operations that only read.
//
// @ ensures (err == nil) == (s == "status" || s == "diff" || s == "log")
// @ ensures err == nil ==> res.String() == s
// @ decreases
func NewSourceOperation(s string) (res SourceOperation, err error) {
	// @ openDupPkgInv
	if s != "status" && s != "diff" && s != "log" {
		return SourceOperation{}, errSourceOperation
	}
	return SourceOperation{s}, nil
}

// String returns the operation.
//
// @ pure
// @ decreases
func (o SourceOperation) String() string { return o.s }

// UpdateOperation selects one guarded nas-update unit.
type UpdateOperation struct{ s string }

// NewUpdateOperation admits the operations that have an update unit.
//
// @ ensures (err == nil) == (s == "preview" || s == "sync" || s == "apply")
// @ ensures err == nil ==> res.String() == s
// @ decreases
func NewUpdateOperation(s string) (res UpdateOperation, err error) {
	// @ openDupPkgInv
	if s != "preview" && s != "sync" && s != "apply" {
		return UpdateOperation{}, errUpdateOperation
	}
	return UpdateOperation{s}, nil
}

// String returns the operation.
//
// @ pure
// @ decreases
func (o UpdateOperation) String() string { return o.s }

func (o UpdateOperation) isApply() bool { return o.s == "apply" }

func (o UpdateOperation) unit() (syspath.Unit, error) {
	return syspath.NewUnit("nas-update-" + o.s + ".service")
}

// Note is an operator's manual-recovery note: nonempty, at most 2048
// characters, no NUL.
type Note struct{ s string }

// NewNote validates an operator's note.
//
// @ ensures err == nil ==> res.String() == s && s != "" && nulFree(s)
// @ decreases
func NewNote(s string) (res Note, err error) {
	// @ openDupPkgInv
	if s == "" {
		return Note{}, errNoteMissing
	}
	if utf8.RuneCountInString(s) > 2048 || !utf8.ValidString(s) || containsNUL(s) {
		return Note{}, errNote
	}
	return Note{s}, nil
}

// String returns the note.
//
// @ pure
// @ decreases
func (n Note) String() string { return n.s }

/*@
ghost
decreases
pure func nulFree(s string) bool { return forall i int :: { s[i] } 0 <= i && i < len(s) ==> s[i] != 0 }
@*/

// @ ensures res == !nulFree(s)
// @ decreases
func containsNUL(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> s[j] != 0
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return true
		}
	}
	return false
}

// Device is a block-device path named by a first-start plan.
type Device struct{ s string }

// NewDevice validates a device path of a reviewed plan.
//
// @ ensures err == nil ==> res.String() == s && s != "" && nulFree(s)
// @ decreases
func NewDevice(s string) (res Device, err error) {
	// @ openDupPkgInv
	if s == "" || utf8.RuneCountInString(s) > 256 || !utf8.ValidString(s) || containsNUL(s) {
		return Device{}, errDevices
	}
	return Device{s}, nil
}

// String returns the device path.
//
// @ pure
// @ decreases
func (d Device) String() string { return d.s }

var errDevices = errors.New("devices must be a bounded list of non-empty strings")

// Devices is a bounded duplicate-free device list.
type Devices struct{ list []Device }

// NewDevices validates a bounded, duplicate-free device list.
//
// @ preserves forall j int :: { &items[j] } 0 <= j && j < len(items) ==> acc(&items[j], _)
// @ ensures err == nil ==> len(res.list) == len(items) && len(res.list) <= 256
// @ ensures err == nil ==> forall j int :: { &res.list[j] } 0 <= j && j < len(res.list) ==> acc(&res.list[j])
func NewDevices(items []string) (res Devices, err error) {
	// @ openDupPkgInv
	if len(items) > 256 {
		return Devices{}, errDevices
	}
	list := make([]Device, 0, len(items))
	seen := make(map[string]bool, len(items))
	// @ invariant 0 <= i && i <= len(items) && len(list) == i
	// @ invariant acc(seen)
	// @ invariant forall j int :: { &items[j] } 0 <= j && j < len(items) ==> acc(&items[j], _)
	// @ invariant forall j int :: { &list[j] } 0 <= j && j < len(list) ==> acc(&list[j])
	for i := 0; i < len(items); i++ {
		item := items[i]
		device, devErr := NewDevice(item)
		if devErr != nil {
			return Devices{}, devErr
		}
		if seen[item] {
			return Devices{}, errors.New("First-start devices contain duplicates")
		}
		seen[item] = true
		list = append( /*@ perm(1/2), @*/ list, device)
	}
	return Devices{list}, nil
}

// Strings returns the validated device paths as a fresh string slice.
//
// @ preserves forall j int :: { &d.list[j] } 0 <= j && j < len(d.list) ==> acc(&d.list[j], _)
// @ ensures len(out) == len(d.list)
// @ ensures forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
func (d Devices) Strings() (out []string) {
	out = make([]string, len(d.list))
	// @ invariant 0 <= i && i <= len(d.list) && len(out) == len(d.list)
	// @ invariant forall j int :: { &d.list[j] } 0 <= j && j < len(d.list) ==> acc(&d.list[j], _)
	// @ invariant forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
	for i := 0; i < len(d.list); i++ {
		out[i] = d.list[i].s
	}
	return out
}
