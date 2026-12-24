package nativerule

// OwnsFirewallObject reports whether a name is in the V2 mutation namespace.
//
// @ ensures owned ==> len(name) == 16 && name[0] == 'n' && name[1] == 'v' && name[2] == '2'
// @ ensures owned ==> (name[3] == 'z' || name[3] == 'h' || name[3] == 'w' || name[3] == 'l' || name[3] == 'r' || name[3] == 'i' || name[3] == 'm' || name[3] == 'a')
// @ ensures owned ==> forall j int :: 4 <= j && j < 16 ==> ('0' <= name[j] && name[j] <= '9') || ('a' <= name[j] && name[j] <= 'f')
// @ decreases
func OwnsFirewallObject(name string) (owned bool) {
	if len(name) != 16 || name[0] != 'n' || name[1] != 'v' || name[2] != '2' {
		return false
	}
	switch name[3] {
	case 'z', 'h', 'w', 'l', 'r', 'i', 'm', 'a':
	default:
		return false
	}
	// @ invariant 4 <= i && i <= 16
	// @ invariant forall j int :: 4 <= j && j < i ==> ('0' <= name[j] && name[j] <= '9') || ('a' <= name[j] && name[j] <= 'f')
	// @ decreases len(name) - i
	for i := 4; i < len(name); i++ {
		ch := name[i]
		if !('0' <= ch && ch <= '9') && !('a' <= ch && ch <= 'f') {
			return false
		}
	}
	return true
}
