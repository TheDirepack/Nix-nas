package reconcilerule

// Repeated returns the first position whose unit stands earlier in the list, or
// -1. A generation is published only without one: of two files that define one
// unit, systemd would run the first it finds.
//
// @ requires acc(units, 1/2)
// @ ensures acc(units, 1/2) && -1 <= res && res < len(units)
// @ ensures res < 0 ==> forall i, j int :: { units[i], units[j] } 0 <= i && i < j && j < len(units) ==> units[i] != units[j]
// @ ensures res >= 0 ==> exists i int :: { units[i] } 0 <= i && i < res && units[i] == units[res]
// @ decreases
func Repeated(units []string) (res int) {
	// @ invariant acc(units, 1/2)
	// @ invariant 0 <= n && n <= len(units)
	// @ invariant forall i, j int :: { units[i], units[j] } 0 <= i && i < j && j < n ==> units[i] != units[j]
	// @ decreases len(units) - n
	for n := 0; n < len(units); n++ {
		// @ invariant acc(units, 1/2)
		// @ invariant 0 <= n && n < len(units) && 0 <= k && k <= n
		// @ invariant forall i, j int :: { units[i], units[j] } 0 <= i && i < j && j < n ==> units[i] != units[j]
		// @ invariant forall i int :: { units[i] } 0 <= i && i < k ==> units[i] != units[n]
		// @ decreases n - k
		for k := 0; k < n; k++ {
			if units[k] == units[n] {
				return n
			}
		}
	}
	return -1
}
