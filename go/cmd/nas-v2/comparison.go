package main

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
