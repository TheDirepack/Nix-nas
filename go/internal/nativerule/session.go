package nativerule

// ValidSessionInstance validates the instance identifier used in unit names and volume paths.
//
// @ ensures valid ==> 1 <= len(value) && len(value) <= 48
// @ ensures valid ==> ('a' <= value[0] && value[0] <= 'z') || ('0' <= value[0] && value[0] <= '9')
// @ ensures valid ==> forall i int :: 1 <= i && i < len(value) ==> ('a' <= value[i] && value[i] <= 'z') || ('0' <= value[i] && value[i] <= '9') || value[i] == '-'
// @ ensures 1 <= len(value) && len(value) <= 48 && (('a' <= value[0] && value[0] <= 'z') || ('0' <= value[0] && value[0] <= '9')) && (forall i int :: 1 <= i && i < len(value) ==> ('a' <= value[i] && value[i] <= 'z') || ('0' <= value[i] && value[i] <= '9') || value[i] == '-') ==> valid
// @ decreases
func ValidSessionInstance(value string) (valid bool) {
	if len(value) == 0 || len(value) > 48 {
		return false
	}
	first := value[0]
	if !('a' <= first && first <= 'z') && !('0' <= first && first <= '9') {
		return false
	}
	// @ invariant 1 <= i && i <= len(value)
	// @ invariant forall j int :: 1 <= j && j < i ==> ('a' <= value[j] && value[j] <= 'z') || ('0' <= value[j] && value[j] <= '9') || value[j] == '-'
	// @ decreases len(value) - i
	for i := 1; i < len(value); i++ {
		ch := value[i]
		if !('a' <= ch && ch <= 'z') && !('0' <= ch && ch <= '9') && ch != '-' {
			return false
		}
	}
	return true
}
