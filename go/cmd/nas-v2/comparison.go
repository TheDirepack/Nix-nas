// +gobra

package main

import "slices"

// @ requires n >= 0 && compare != nil
// @ ensures len(order) == n
// @ ensures forall i int :: { &order[i] } 0 <= i && i < len(order) ==> acc(&order[i])
// @ ensures forall i int :: { order[i] } 0 <= i && i < len(order) ==> 0 <= order[i] && order[i] < n
func sortedIndices(n int, compare func(int, int) int) (order []int) {
	order = make([]int, n)
	// @ invariant 0 <= i && i <= n && len(order) == n
	// @ invariant forall j int :: { &order[j] } 0 <= j && j < len(order) ==> acc(&order[j])
	// @ invariant forall j int :: { order[j] } 0 <= j && j < i ==> order[j] == j
	for i := 0; i < n; i++ {
		order[i] = i
	}
	slices.SortStableFunc(order, compare)
	return order
}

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

// @ preserves acc(values, 1/2)
// @ ensures forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
func sortedStringKeys(values map[string]string) (keys []string) {
	// @ invariant acc(values, 1/2)
	// @ invariant forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
	for key := range values /*@ with k @*/ {
		keys = append( /*@ perm(1/2), @*/ keys, key)
	}
	slices.Sort(keys)
	return keys
}

// @ preserves acc(files, 1/2)
// @ ensures forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
func sortedFileNames(files map[string][]byte) (keys []string) {
	// @ invariant acc(files, 1/2)
	// @ invariant forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
	for key := range files /*@ with k @*/ {
		keys = append( /*@ perm(1/2), @*/ keys, key)
	}
	slices.Sort(keys)
	return keys
}

// @ preserves acc(members, 1/2)
// @ ensures forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
func sortedSetKeys(members map[string]bool) (keys []string) {
	// @ invariant acc(members, 1/2)
	// @ invariant forall i int :: { &keys[i] } 0 <= i && i < len(keys) ==> acc(&keys[i])
	for key := range members /*@ with k @*/ {
		keys = append( /*@ perm(1/2), @*/ keys, key)
	}
	slices.Sort(keys)
	return keys
}

// @ requires size >= 0
// @ ensures 0 <= n && n <= size
// @ ensures available <= 0 ==> n == 0
// @ ensures 0 < available && available < size ==> n == available
// @ ensures size <= available ==> n == size
func outputPrefix(size, available int) (n int) {
	if available <= 0 {
		return 0
	}
	if available < size {
		return available
	}
	return size
}
