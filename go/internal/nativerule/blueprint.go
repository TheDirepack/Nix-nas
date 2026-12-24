package nativerule

// SafeBlueprintRune excludes Unicode controls and line/paragraph separators.
//
// @ ensures safe == (ch >= 32 && (ch < 127 || ch > 159) && ch != 0x2028 && ch != 0x2029)
// @ decreases
func SafeBlueprintRune(ch rune) (safe bool) {
	return ch >= 32 && (ch < 127 || ch > 159) && ch != 0x2028 && ch != 0x2029
}

// OwnsBlueprintApplication identifies the slugs the blueprint may publish or remove.
//
// @ ensures owned ==> 4 <= len(slug) && len(slug) <= 128 && slug[0] == 'v' && slug[1] == '2' && slug[2] == '-'
// @ ensures owned ==> ('0' <= slug[3] && slug[3] <= '9') || ('a' <= slug[3] && slug[3] <= 'z')
// @ ensures owned ==> forall j int :: 4 <= j && j < len(slug) ==> ('0' <= slug[j] && slug[j] <= '9') || ('a' <= slug[j] && slug[j] <= 'z') || slug[j] == '-'
// @ decreases
func OwnsBlueprintApplication(slug string) (owned bool) {
	if len(slug) < 4 || len(slug) > 128 || slug[0] != 'v' || slug[1] != '2' || slug[2] != '-' {
		return false
	}
	first := slug[3]
	if !('0' <= first && first <= '9') && !('a' <= first && first <= 'z') {
		return false
	}
	// @ invariant 4 <= i && i <= len(slug)
	// @ invariant forall j int :: 4 <= j && j < i ==> ('0' <= slug[j] && slug[j] <= '9') || ('a' <= slug[j] && slug[j] <= 'z') || slug[j] == '-'
	// @ decreases len(slug) - i
	for i := 4; i < len(slug); i++ {
		ch := slug[i]
		if !('0' <= ch && ch <= '9') && !('a' <= ch && ch <= 'z') && ch != '-' {
			return false
		}
	}
	return true
}
