package main

import "slices"

// @ ensures (a < b ==> result == -1) && (a == b ==> result == 0) && (a > b ==> result == 1)
func compareInt(a, b int) (result int) {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// @ preserves forall i int :: { &order[i] } 0 <= i && i < len(order) ==> acc(&order[i], 1/1024)
// @ ensures result == 0 ==> forall i int :: { order[i] } 0 <= i && i < len(order) ==> order[i] == 0
func firstComparison(order ...int) (result int) {
	// @ invariant 0 <= i && i <= len(order)
	// @ invariant forall j int :: { &order[j] } 0 <= j && j < len(order) ==> acc(&order[j], 1/1024)
	// @ invariant forall j int :: { order[j] } 0 <= j && j < i ==> order[j] == 0
	for i := 0; i < len(order); i++ {
		if order[i] != 0 {
			return order[i]
		}
	}
	return 0
}

// @ requires acc(values, _)
// @ ensures forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
func sortedStringKeys(values map[string]string) (keys []string) {
	// @ invariant acc(values, _)
	// @ invariant forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
	for key := range values {
		keys = append( /*@ perm(1/2), @*/ keys, key)
	}
	slices.Sort(keys)
	return keys
}

// @ requires acc(files, _)
// @ ensures forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
func sortedFileNames(files map[string][]byte) (keys []string) {
	// @ invariant acc(files, _)
	// @ invariant forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
	for key := range files {
		keys = append( /*@ perm(1/2), @*/ keys, key)
	}
	slices.Sort(keys)
	return keys
}

// @ requires acc(members, _)
// @ ensures forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
func sortedSetKeys(members map[string]bool) (keys []string) {
	// @ invariant acc(members, _)
	// @ invariant forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
	for key := range members {
		keys = append( /*@ perm(1/2), @*/ keys, key)
	}
	slices.Sort(keys)
	return keys
}
