package nativerule

// SafeSystemdUnitToken accepts only ASCII unit-name characters and rules out
// leading hyphens before a unit name becomes a systemctl operand.
//
// @ ensures allowed ==> len(value) >= 1 && value[0] != '-'
// @ ensures allowed ==> forall i int :: 0 <= i && i < len(value) ==> ('a' <= value[i] && value[i] <= 'z') || ('A' <= value[i] && value[i] <= 'Z') || ('0' <= value[i] && value[i] <= '9') || value[i] == '_' || value[i] == '.' || value[i] == '@' || value[i] == ':' || value[i] == '-'
// @ ensures len(value) >= 1 && value[0] != '-' && (forall i int :: 0 <= i && i < len(value) ==> ('a' <= value[i] && value[i] <= 'z') || ('A' <= value[i] && value[i] <= 'Z') || ('0' <= value[i] && value[i] <= '9') || value[i] == '_' || value[i] == '.' || value[i] == '@' || value[i] == ':' || value[i] == '-') ==> allowed
// @ decreases
func SafeSystemdUnitToken(value string) (allowed bool) {
	if len(value) == 0 || value[0] == '-' {
		return false
	}
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: 0 <= j && j < i ==> ('a' <= value[j] && value[j] <= 'z') || ('A' <= value[j] && value[j] <= 'Z') || ('0' <= value[j] && value[j] <= '9') || value[j] == '_' || value[j] == '.' || value[j] == '@' || value[j] == ':' || value[j] == '-'
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		ch := value[i]
		letter := 'a' <= ch && ch <= 'z' || 'A' <= ch && ch <= 'Z'
		digit := '0' <= ch && ch <= '9'
		if !letter && !digit && ch != '_' && ch != '.' && ch != '@' && ch != ':' && ch != '-' {
			return false
		}
	}
	return true
}
