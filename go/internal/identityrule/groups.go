package identityrule

const maxGroupLength = 1024

/*@
// plainSpec holds for a byte that cannot separate two names in a group header.
ghost
decreases
pure func plainSpec(c byte) bool { return c >= ' ' && c != 0x7f && c != '|' && c != ',' }
@*/

// ValidGroup accepts a group name that stays one name when a proxy joins the
// groups of a user into a header with "|" or ",". Without this, a group named
// "x|nas_admin" would pass for the administrator group.
//
// @ ensures res ==> 1 <= len(s) && len(s) <= maxGroupLength && s[0] != ' ' && s[len(s)-1] != ' '
// @ ensures res ==> forall i int :: { s[i] } 0 <= i && i < len(s) ==> plainSpec(s[i])
// @ decreases
func ValidGroup(s string) (res bool) {
	if len(s) == 0 || len(s) > maxGroupLength || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> plainSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < ' ' || c == 0x7f || c == '|' || c == ',' {
			return false
		}
	}
	return true
}
