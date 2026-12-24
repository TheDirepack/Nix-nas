package claimrule

/*@
ghost
requires acc(items, _)
decreases
pure func ContainsSpec(items []string, s string) bool {
	return exists j int :: { items[j] } 0 <= j && j < len(items) && items[j] == s
}
@*/

// Contains reports whether s is one of items. A reference to a capability,
// credential, storage resource or network profile is admitted only when
// the name is among those declared.
//
// @ requires acc(items, 1/4)
// @ ensures acc(items, 1/4)
// @ ensures res == ContainsSpec(items, s)
// @ decreases
func Contains(items []string, s string) (res bool) {
	// @ invariant acc(items, 1/4)
	// @ invariant 0 <= i && i <= len(items)
	// @ invariant forall j int :: { items[j] } 0 <= j && j < i ==> items[j] != s
	// @ decreases len(items) - i
	for i := 0; i < len(items); i++ {
		if items[i] == s {
			return true
		}
	}
	return false
}

// AccessCapability is declared by every service without being listed.
const AccessCapability = "access"

// Declared reports whether a service declares capability: the implicit access
// capability or one it lists.
//
// @ requires acc(listed, 1/2)
// @ ensures acc(listed, 1/2)
// @ ensures res == (capability == AccessCapability || ContainsSpec(listed, capability))
// @ decreases
func Declared(listed []string, capability string) (res bool) {
	return capability == AccessCapability || Contains(listed, capability)
}
