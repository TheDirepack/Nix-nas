package identityplan

import "github.com/TheDirepack/Nix-nas/go/internal/identityrule"

// ApprovePutFolder approves writing a managed folder, which creates it or
// replaces one the appliance owns. A folder that exists in the reading without
// being owned is never replaced.
//
// @ requires acc(r)
// @ requires forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ requires forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ ensures acc(r)
// @ ensures forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ ensures forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == PutFolder && ap.target.subject == id
// @ ensures ap != nil ==> !(id elem seq(observed)) || (id elem seq(owned))
// @ decreases
func (r *Read) ApprovePutFolder(id string, observed, owned []string) (ap *Approval, refusal Refusal) {
	if _, managed := identityrule.ManagedFolder(id); !managed {
		return nil, Invalid
	}
	desired := []string{id}
	if _, found := identityrule.Foreign(desired, observed, owned); found {
		return nil, Foreign
	}
	// @ assert seq(desired)[0] == id
	return r.grant(PutFolder, id, "", "", false)
}

// ApprovePutDevice approves writing a device, with the same ownership rule as
// ApprovePutFolder.
//
// @ requires acc(r)
// @ requires forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ requires forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ ensures acc(r)
// @ ensures forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ ensures forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == PutDevice && ap.target.subject == id
// @ ensures ap != nil ==> identityrule.ValidDeviceSpec(id) && (!(id elem seq(observed)) || (id elem seq(owned)))
// @ decreases
func (r *Read) ApprovePutDevice(id string, observed, owned []string) (ap *Approval, refusal Refusal) {
	if !identityrule.ValidDevice(id) {
		return nil, Invalid
	}
	desired := []string{id}
	if _, found := identityrule.Foreign(desired, observed, owned); found {
		return nil, Foreign
	}
	// @ assert seq(desired)[0] == id
	return r.grant(PutDevice, id, "", "", false)
}

// ApproveDeleteFolder approves deleting a managed folder that exists, is owned
// and is no longer desired.
//
// @ requires acc(r)
// @ requires forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ requires forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ requires forall i int :: { &desired[i] } 0 <= i && i < len(desired) ==> acc(&desired[i], 1/2)
// @ ensures acc(r)
// @ ensures forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ ensures forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ ensures forall i int :: { &desired[i] } 0 <= i && i < len(desired) ==> acc(&desired[i], 1/2)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == DeleteFolder && ap.target.subject == id
// @ ensures ap != nil ==> (id elem seq(owned)) && (id elem seq(observed)) && !(id elem seq(desired))
// @ decreases
func (r *Read) ApproveDeleteFolder(id string, owned, observed, desired []string) (ap *Approval, refusal Refusal) {
	if _, managed := identityrule.ManagedFolder(id); !managed {
		return nil, Invalid
	}
	if !identityrule.MayDelete(id, owned, observed, desired) {
		return nil, NotDeletable
	}
	return r.grant(DeleteFolder, id, "", "", false)
}

// ApproveDeleteDevice approves deleting a device that exists, is owned and is
// no longer desired.
//
// @ requires acc(r)
// @ requires forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ requires forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ requires forall i int :: { &desired[i] } 0 <= i && i < len(desired) ==> acc(&desired[i], 1/2)
// @ ensures acc(r)
// @ ensures forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ ensures forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ ensures forall i int :: { &desired[i] } 0 <= i && i < len(desired) ==> acc(&desired[i], 1/2)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == DeleteDevice && ap.target.subject == id
// @ ensures ap != nil ==> identityrule.ValidDeviceSpec(id) && (id elem seq(owned)) && (id elem seq(observed)) && !(id elem seq(desired))
// @ decreases
func (r *Read) ApproveDeleteDevice(id string, owned, observed, desired []string) (ap *Approval, refusal Refusal) {
	if !identityrule.ValidDevice(id) {
		return nil, Invalid
	}
	if !identityrule.MayDelete(id, owned, observed, desired) {
		return nil, NotDeletable
	}
	return r.grant(DeleteDevice, id, "", "", false)
}

// ApproveRestart approves restarting Syncthing when the reading says it is
// required.
//
// @ requires acc(r)
// @ ensures acc(r)
// @ ensures (ap != nil) == (refusal == Approved)
// @ ensures ap == nil ==> r.spent == old(r.spent)
// @ ensures ap != nil ==> !old(r.spent) && r.spent && acc(ap) && ap.target.kind == Restart && required
// @ decreases
func (r *Read) ApproveRestart(required bool) (ap *Approval, refusal Refusal) {
	if !required {
		return nil, NotNeeded
	}
	return r.grant(Restart, "", "", "", false)
}
