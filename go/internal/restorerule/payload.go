package restorerule

// Layout names of a bundle.
const (
	BundleManifest = "manifest.json"
	PayloadRoot    = "payload"
)

/*@
// UniqueSpec holds when no name repeats.
ghost
decreases
pure func UniqueSpec(s seq[string]) bool {
	return forall i int :: { s[i] } 0 <= i && i < len(s) ==> !(s[i] elem s[:i])
}

// SameSetSpec holds when both lists name the same set in the same number.
ghost
decreases
pure func SameSetSpec(expected, actual seq[string]) bool {
	return len(expected) == len(actual) &&
		(forall i int :: { actual[i] } 0 <= i && i < len(actual) ==> actual[i] elem expected) &&
		(forall i int :: { expected[i] } 0 <= i && i < len(expected) ==> expected[i] elem actual)
}

ghost
decreases
pure func TopLevelSpec(names seq[string]) bool {
	return len(names) == 2 &&
		((names[0] == BundleManifest && names[1] == PayloadRoot) ||
			(names[0] == PayloadRoot && names[1] == BundleManifest))
}

// VerifiedSpec is the payload check of one authority: it must exist and its
// digest must equal the manifest's.
ghost
decreases
pure func VerifiedSpec(found bool, expected, actual string) bool {
	return found && expected == actual
}
@*/

// contains reports whether name is among the first n of list.
//
// @ requires 0 <= n && n <= len(list)
// @ preserves forall j int :: { &list[j] } 0 <= j && j < len(list) ==> acc(&list[j], 1/4)
// @ ensures seq(list) == old(seq(list))
// @ ensures res == (name elem seq(list)[:n])
// @ decreases
func contains(list []string, name string, n int) (res bool) {
	// @ ghost entry := seq(list)
	// @ invariant 0 <= i && i <= n
	// @ invariant forall j int :: { &list[j] } 0 <= j && j < len(list) ==> acc(&list[j], 1/4)
	// @ invariant seq(list) == entry
	// @ invariant forall j int :: { entry[j] } 0 <= j && j < i ==> entry[j] != name
	// @ decreases n - i
	for i := 0; i < n; i++ {
		// @ assert seq(list)[i] == list[i]
		if list[i] == name {
			return true
		}
	}
	return false
}

// Unique reports whether no name repeats.
//
// @ preserves forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j], 1/4)
// @ ensures seq(names) == old(seq(names))
// @ ensures res == UniqueSpec(seq(names))
// @ decreases
func Unique(names []string) (res bool) {
	// @ ghost entry := seq(names)
	// @ invariant 0 <= i && i <= len(names)
	// @ invariant forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j], 1/4)
	// @ invariant seq(names) == entry
	// @ invariant forall j int :: { entry[j] } 0 <= j && j < i ==> !(entry[j] elem entry[:j])
	// @ decreases len(names) - i
	for i := 0; i < len(names); i++ {
		if contains(names, names[i], i) {
			return false
		}
	}
	return true
}

// Resolve finds the registry authority a manifest entry names. An unknown
// name is refused; there is no default authority.
//
// @ preserves forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j], 1/4)
// @ ensures seq(names) == old(seq(names))
// @ ensures ok ==> 0 <= idx && idx < len(names) && names[idx] == name && !(name elem seq(names)[:idx])
// @ ensures !ok ==> !(name elem seq(names))
// @ ensures ok && UniqueSpec(seq(names)) ==> forall j int :: { names[j] } 0 <= j && j < len(names) && names[j] == name ==> j == idx
// @ decreases
func Resolve(names []string, name string) (idx int, ok bool) {
	// @ ghost entry := seq(names)
	// @ invariant 0 <= i && i <= len(names)
	// @ invariant forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j], 1/4)
	// @ invariant seq(names) == entry
	// @ invariant forall j int :: { entry[j] } 0 <= j && j < i ==> entry[j] != name
	// @ decreases len(names) - i
	for i := 0; i < len(names); i++ {
		// @ assert seq(names)[i] == names[i]
		if names[i] == name {
			// @ assert forall j int :: { entry[j] } 0 <= j && j < len(names) && entry[j] == name ==> UniqueSpec(entry) ==> j == i
			return i, true
		}
	}
	// @ assert !(name elem entry)
	return 0, false
}

// SameSet reports whether the payload directory holds exactly the captured
// authorities: every present name is captured, every captured name is
// present, and neither list is longer.
//
// @ preserves forall j int :: { &expected[j] } 0 <= j && j < len(expected) ==> acc(&expected[j], 1/4)
// @ preserves forall j int :: { &actual[j] } 0 <= j && j < len(actual) ==> acc(&actual[j], 1/4)
// @ ensures seq(expected) == old(seq(expected)) && seq(actual) == old(seq(actual))
// @ ensures res == SameSetSpec(seq(expected), seq(actual))
// @ decreases
func SameSet(expected, actual []string) (res bool) {
	if len(expected) != len(actual) {
		return false
	}
	// @ ghost expectedAtEntry := seq(expected)
	// @ ghost actualAtEntry := seq(actual)
	// @ invariant 0 <= i && i <= len(actual)
	// @ invariant forall j int :: { &expected[j] } 0 <= j && j < len(expected) ==> acc(&expected[j], 1/4)
	// @ invariant forall j int :: { &actual[j] } 0 <= j && j < len(actual) ==> acc(&actual[j], 1/4)
	// @ invariant seq(expected) == expectedAtEntry && seq(actual) == actualAtEntry
	// @ invariant forall j int :: { actualAtEntry[j] } 0 <= j && j < i ==> actualAtEntry[j] elem expectedAtEntry
	// @ decreases len(actual) - i
	for i := 0; i < len(actual); i++ {
		if !contains(expected, actual[i], len(expected)) {
			return false
		}
	}
	// @ invariant 0 <= i && i <= len(expected)
	// @ invariant forall j int :: { &expected[j] } 0 <= j && j < len(expected) ==> acc(&expected[j], 1/4)
	// @ invariant forall j int :: { &actual[j] } 0 <= j && j < len(actual) ==> acc(&actual[j], 1/4)
	// @ invariant seq(expected) == expectedAtEntry && seq(actual) == actualAtEntry
	// @ invariant forall j int :: { expectedAtEntry[j] } 0 <= j && j < i ==> expectedAtEntry[j] elem actualAtEntry
	// @ decreases len(expected) - i
	for i := 0; i < len(expected); i++ {
		if !contains(actual, expected[i], len(actual)) {
			return false
		}
	}
	return true
}

// TopLevel reports whether a staging directory holds exactly the manifest and
// the payload root.
//
// @ preserves forall j int :: { &names[j] } 0 <= j && j < len(names) ==> acc(&names[j], 1/4)
// @ ensures seq(names) == old(seq(names))
// @ ensures res == TopLevelSpec(seq(names))
// @ decreases
func TopLevel(names []string) (res bool) {
	if len(names) != 2 {
		return false
	}
	return (names[0] == BundleManifest && names[1] == PayloadRoot) ||
		(names[0] == PayloadRoot && names[1] == BundleManifest)
}

// FirstFailure returns the position of the first captured authority whose
// payload is missing or whose digest differs from the manifest, or -1 when
// every one is verified. Restore commits a staging tree only on -1.
//
// @ requires len(found) == len(expected) && len(expected) == len(actual)
// @ preserves forall j int :: { &found[j] } 0 <= j && j < len(found) ==> acc(&found[j], 1/4)
// @ preserves forall j int :: { &expected[j] } 0 <= j && j < len(expected) ==> acc(&expected[j], 1/4)
// @ preserves forall j int :: { &actual[j] } 0 <= j && j < len(actual) ==> acc(&actual[j], 1/4)
// @ ensures seq(found) == old(seq(found)) && seq(expected) == old(seq(expected)) && seq(actual) == old(seq(actual))
// @ ensures -1 <= res && res < len(expected)
// @ ensures res == -1 ==> forall j int :: { expected[j] } 0 <= j && j < len(expected) ==> VerifiedSpec(found[j], expected[j], actual[j])
// @ ensures res >= 0 ==> !VerifiedSpec(found[res], expected[res], actual[res])
// @ ensures res >= 0 ==> forall j int :: { expected[j] } 0 <= j && j < res ==> VerifiedSpec(found[j], expected[j], actual[j])
// @ decreases
func FirstFailure(found []bool, expected, actual []string) (res int) {
	// @ ghost foundAtEntry := seq(found)
	// @ ghost expectedAtEntry := seq(expected)
	// @ ghost actualAtEntry := seq(actual)
	// @ invariant 0 <= i && i <= len(expected)
	// @ invariant forall j int :: { &found[j] } 0 <= j && j < len(found) ==> acc(&found[j], 1/4)
	// @ invariant forall j int :: { &expected[j] } 0 <= j && j < len(expected) ==> acc(&expected[j], 1/4)
	// @ invariant forall j int :: { &actual[j] } 0 <= j && j < len(actual) ==> acc(&actual[j], 1/4)
	// @ invariant seq(found) == foundAtEntry && seq(expected) == expectedAtEntry && seq(actual) == actualAtEntry
	// @ invariant forall j int :: { expectedAtEntry[j] } 0 <= j && j < i ==> VerifiedSpec(foundAtEntry[j], expectedAtEntry[j], actualAtEntry[j])
	// @ decreases len(expected) - i
	for i := 0; i < len(expected); i++ {
		if !found[i] || expected[i] != actual[i] {
			return i
		}
	}
	return -1
}
