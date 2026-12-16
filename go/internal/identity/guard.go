package identity

import (
	"sync/atomic"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
)

// readSerial numbers the readings that approvals derive from.
var readSerial atomic.Uint64

// newRead starts the reading for one request. A call follows the reads that
// supply the state its decision uses and precedes that one request: a reading
// approves once, so the next request starts a new one.
func newRead() *identityplan.Read { return identityplan.NewRead(readSerial.Add(1)) }

var refusalReasons = map[identityplan.Refusal]string{
	identityplan.Spent:                "its reading was already used",
	identityplan.Reserved:             "the account belongs to Authentik or the appliance",
	identityplan.Invalid:              "the target is not valid",
	identityplan.Role:                 "an account cannot be disabled and an administrator",
	identityplan.Exists:               "it exists already",
	identityplan.NoOtherAdministrator: "no other enabled administrator would remain",
	identityplan.Foreign:              "the appliance does not own it",
	identityplan.NotDeletable:         "it is not owned, present and no longer desired",
	identityplan.Policy:               "it is outside what the appliance manages",
	identityplan.NotNeeded:            "it is not needed",
}

// refused explains why no approval was issued for subject.
func refused(refusal identityplan.Refusal, subject string) error {
	return syncErr("Refusing to change %s: %s", subject, refusalReasons[refusal])
}
