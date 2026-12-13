// +gobra

// @ dup pkgInvariant errJobID != nil && errPlanDigest != nil && errCapability != nil && errServiceID != nil && errActionName != nil && errServiceMode != nil && errDevices != nil

package cockpitapi

import (
	"errors"
	"unicode/utf8"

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
)

// @ ensures res ==> forall j int :: { s[j] } 0 <= j && j < len(s) ==> '0' <= s[j] && s[j] <= '9' || 'a' <= s[j] && s[j] <= 'f'
// @ decreases
func lowerHex(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> '0' <= s[j] && s[j] <= '9' || 'a' <= s[j] && s[j] <= 'f'
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// JobID names one first-start worker run: 24 lowercase hex digits.
type JobID struct{ s string }

// NewJobID validates a first-start worker identifier.
//
// @ ensures err == nil ==> len(res.String()) == 24
// @ decreases
func NewJobID(s string) (res JobID, err error) {
	// @ openDupPkgInv
	if len(s) != 24 || !lowerHex(s) {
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
// @ ensures err == nil ==> len(res.String()) == 64
// @ decreases
func NewPlanDigest(s string) (res PlanDigest, err error) {
	// @ openDupPkgInv
	if len(s) != 64 || !lowerHex(s) {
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
// @ ensures err == nil ==> len(res.String()) == 48
// @ decreases
func NewCapability(s string) (res Capability, err error) {
	// @ openDupPkgInv
	if len(s) != 48 || !lowerHex(s) {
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
// @ ensures err == nil ==> 0 < len(res.String()) && len(res.String()) <= 64
// @ decreases
func NewServiceID(s string) (res ServiceID, err error) {
	// @ openDupPkgInv
	if len(s) == 0 || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return ServiceID{}, errServiceID
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ decreases len(s) - i
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return ServiceID{}, errServiceID
		}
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
type ActionName struct {
	restart bool
	job     ServiceID
}

func NewActionName(s string) (ActionName, error) {
	if s == protectedRestartName {
		return ActionName{restart: true}, nil
	}
	id, err := NewServiceID(s)
	if err != nil {
		return ActionName{}, errActionName
	}
	return ActionName{job: id}, nil
}

func (n ActionName) String() string {
	if n.restart {
		return protectedRestartName
	}
	return n.job.String()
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

func NewSourceOperation(s string) (SourceOperation, error) {
	if s != "status" && s != "diff" && s != "log" {
		return SourceOperation{}, errors.New("Unsupported source-control operation")
	}
	return SourceOperation{s}, nil
}

func (o SourceOperation) String() string { return o.s }

// UpdateOperation selects one guarded nas-update unit.
type UpdateOperation struct{ s string }

func NewUpdateOperation(s string) (UpdateOperation, error) {
	if s != "preview" && s != "sync" && s != "apply" {
		return UpdateOperation{}, errors.New("Unsupported update operation")
	}
	return UpdateOperation{s}, nil
}

func (o UpdateOperation) String() string { return o.s }

func (o UpdateOperation) isApply() bool { return o.s == "apply" }

func (o UpdateOperation) unit() (syspath.Unit, error) {
	return syspath.NewUnit("nas-update-" + o.s + ".service")
}

// Note is an operator's manual-recovery note: nonempty, at most 2048
// characters, no NUL.
type Note struct{ s string }

func NewNote(s string) (Note, error) {
	switch {
	case s == "":
		return Note{}, errors.New("note is required")
	case utf8.RuneCountInString(s) > 2048 || !utf8.ValidString(s) || containsNUL(s):
		return Note{}, errors.New("note must be a string no longer than 2048 characters")
	}
	return Note{s}, nil
}

func (n Note) String() string { return n.s }

// @ decreases
func containsNUL(s string) bool {
	// @ invariant 0 <= i && i <= len(s)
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

func NewDevice(s string) (Device, error) {
	if s == "" || utf8.RuneCountInString(s) > 256 || !utf8.ValidString(s) || containsNUL(s) {
		return Device{}, errDevices
	}
	return Device{s}, nil
}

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
