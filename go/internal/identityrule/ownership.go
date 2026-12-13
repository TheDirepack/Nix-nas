package identityrule

// contains reports whether s is an element of list.
//
// @ requires forall i int :: { &list[i] } 0 <= i && i < len(list) ==> acc(&list[i], 1/4)
// @ ensures forall i int :: { &list[i] } 0 <= i && i < len(list) ==> acc(&list[i], 1/4)
// @ ensures res == (s elem seq(list))
// @ decreases
func contains(list []string, s string) (res bool) {
	// @ invariant 0 <= i && i <= len(list)
	// @ invariant forall j int :: { &list[j] } 0 <= j && j < len(list) ==> acc(&list[j], 1/4)
	// @ invariant forall j int :: { seq(list)[j] } 0 <= j && j < i ==> seq(list)[j] != s
	// @ decreases len(list) - i
	for i := 0; i < len(list); i++ {
		// @ assert seq(list)[i] == list[i]
		if list[i] == s {
			return true
		}
	}
	return false
}

// Foreign returns the first desired object that already exists without being
// owned, so that nothing the appliance did not create is ever replaced.
//
// @ requires forall i int :: { &desired[i] } 0 <= i && i < len(desired) ==> acc(&desired[i], 1/2)
// @ requires forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ requires forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ ensures forall i int :: { &desired[i] } 0 <= i && i < len(desired) ==> acc(&desired[i], 1/2)
// @ ensures forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ ensures forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ ensures found ==> (res elem seq(observed)) && !(res elem seq(owned))
// @ ensures !found ==> forall i int :: { seq(desired)[i] } 0 <= i && i < len(desired) ==> !(seq(desired)[i] elem seq(observed)) || (seq(desired)[i] elem seq(owned))
// @ decreases
func Foreign(desired, observed, owned []string) (res string, found bool) {
	// @ ghost d, o, w := seq(desired), seq(observed), seq(owned)
	// @ invariant 0 <= i && i <= len(desired)
	// @ invariant forall j int :: { &desired[j] } 0 <= j && j < len(desired) ==> acc(&desired[j], 1/2)
	// @ invariant forall j int :: { &observed[j] } 0 <= j && j < len(observed) ==> acc(&observed[j], 1/2)
	// @ invariant forall j int :: { &owned[j] } 0 <= j && j < len(owned) ==> acc(&owned[j], 1/2)
	// @ invariant d == seq(desired) && o == seq(observed) && w == seq(owned)
	// @ invariant forall j int :: { d[j] } 0 <= j && j < i ==> !(d[j] elem o) || (d[j] elem w)
	// @ decreases len(desired) - i
	for i := 0; i < len(desired); i++ {
		name := desired[i]
		// @ assert d[i] == name
		if contains(observed, name) && !contains(owned, name) {
			return name, true
		}
	}
	return "", false
}

// MayDelete reports whether an object may be deleted: the appliance owns it, it
// exists, and it is no longer desired.
//
// @ requires forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ requires forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ requires forall i int :: { &desired[i] } 0 <= i && i < len(desired) ==> acc(&desired[i], 1/2)
// @ ensures forall i int :: { &owned[i] } 0 <= i && i < len(owned) ==> acc(&owned[i], 1/2)
// @ ensures forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ ensures forall i int :: { &desired[i] } 0 <= i && i < len(desired) ==> acc(&desired[i], 1/2)
// @ ensures res == ((name elem seq(owned)) && (name elem seq(observed)) && !(name elem seq(desired)))
// @ decreases
func MayDelete(name string, owned, observed, desired []string) (res bool) {
	return contains(owned, name) && contains(observed, name) && !contains(desired, name)
}

// SharedExactly reports whether a folder is shared with every wanted device and
// with no other device than the local one.
//
// @ requires forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ requires forall i int :: { &wanted[i] } 0 <= i && i < len(wanted) ==> acc(&wanted[i], 1/2)
// @ ensures forall i int :: { &observed[i] } 0 <= i && i < len(observed) ==> acc(&observed[i], 1/2)
// @ ensures forall i int :: { &wanted[i] } 0 <= i && i < len(wanted) ==> acc(&wanted[i], 1/2)
// @ ensures res ==> forall i int :: { seq(observed)[i] } 0 <= i && i < len(observed) ==> seq(observed)[i] == local || (seq(observed)[i] elem seq(wanted))
// @ ensures res ==> forall i int :: { seq(wanted)[i] } 0 <= i && i < len(wanted) ==> (seq(wanted)[i] elem seq(observed))
// @ decreases
func SharedExactly(observed, wanted []string, local string) (res bool) {
	// @ ghost o, w := seq(observed), seq(wanted)
	// @ invariant 0 <= i && i <= len(observed)
	// @ invariant forall j int :: { &observed[j] } 0 <= j && j < len(observed) ==> acc(&observed[j], 1/2)
	// @ invariant forall j int :: { &wanted[j] } 0 <= j && j < len(wanted) ==> acc(&wanted[j], 1/2)
	// @ invariant o == seq(observed) && w == seq(wanted)
	// @ invariant forall j int :: { o[j] } 0 <= j && j < i ==> o[j] == local || (o[j] elem w)
	// @ decreases len(observed) - i
	for i := 0; i < len(observed); i++ {
		// @ assert o[i] == observed[i]
		if observed[i] != local && !contains(wanted, observed[i]) {
			return false
		}
	}
	// @ invariant 0 <= i && i <= len(wanted)
	// @ invariant forall j int :: { &observed[j] } 0 <= j && j < len(observed) ==> acc(&observed[j], 1/2)
	// @ invariant forall j int :: { &wanted[j] } 0 <= j && j < len(wanted) ==> acc(&wanted[j], 1/2)
	// @ invariant o == seq(observed) && w == seq(wanted)
	// @ invariant forall j int :: { w[j] } 0 <= j && j < i ==> (w[j] elem o)
	// @ decreases len(wanted) - i
	for i := 0; i < len(wanted); i++ {
		// @ assert w[i] == wanted[i]
		if !contains(observed, wanted[i]) {
			return false
		}
	}
	return true
}

// DeviceOwner decides which of the users claiming a device gets it. A device
// the appliance did not create goes to nobody. One claimed by several users
// stays with the user whose folder already has it, so nobody can take or block
// a device by claiming it as well.
//
// @ requires forall i int :: { &claimants[i] } 0 <= i && i < len(claimants) ==> acc(&claimants[i], 1/2)
// @ ensures forall i int :: { &claimants[i] } 0 <= i && i < len(claimants) ==> acc(&claimants[i], 1/2)
// @ ensures ok ==> !foreign && (owner elem seq(claimants))
// @ ensures ok && len(claimants) != 1 ==> owner == holder
// @ ensures !foreign && (holder elem seq(claimants)) ==> ok && owner == holder
// @ ensures !foreign && len(claimants) == 1 ==> ok
// @ decreases
func DeviceOwner(claimants []string, holder string, foreign bool) (owner string, ok bool) {
	if foreign {
		return "", false
	}
	if contains(claimants, holder) {
		return holder, true
	}
	if len(claimants) != 1 {
		return "", false
	}
	// @ assert seq(claimants)[0] == claimants[0]
	return claimants[0], true
}
