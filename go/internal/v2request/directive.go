package v2request

// SafeDirectiveValue reports whether a string has no NUL, LF, or CR bytes.
//
// @ ensures safe ==> forall i int :: 0 <= i && i < len(value) ==> value[i] != 0 && value[i] != 10 && value[i] != 13
// @ ensures (forall i int :: 0 <= i && i < len(value) ==> value[i] != 0 && value[i] != 10 && value[i] != 13) ==> safe
// @ decreases
func SafeDirectiveValue(value string) (safe bool) {
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: 0 <= j && j < i ==> value[j] != 0 && value[j] != 10 && value[j] != 13
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case 0, '\n', '\r':
			return false
		}
	}
	return true
}
