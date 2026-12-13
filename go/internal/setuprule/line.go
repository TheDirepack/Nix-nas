package setuprule

// SecretLine returns the length of the single line in raw after removing at
// most one LF, CR or CRLF terminator. An empty line and any remaining control
// byte are refused.
//
// @ preserves forall i int :: { &raw[i] } 0 <= i && i < len(raw) ==> acc(&raw[i], 1/4)
// @ ensures ok ==> 0 < n && n <= len(raw) && len(raw) <= n+2
// @ ensures ok ==> forall i int :: { &raw[i] } 0 <= i && i < n ==> raw[i] >= 0x20 && raw[i] != 0x7f
// @ ensures ok ==> forall i int :: { &raw[i] } n <= i && i < len(raw) ==> raw[i] == '\r' || raw[i] == '\n'
// @ decreases
func SecretLine(raw []byte) (n int, ok bool) {
	n = len(raw)
	if n >= 2 && raw[n-2] == '\r' && raw[n-1] == '\n' {
		n -= 2
	} else if n >= 1 && (raw[n-1] == '\n' || raw[n-1] == '\r') {
		n--
	}
	if n == 0 {
		return 0, false
	}
	// @ invariant forall j int :: { &raw[j] } 0 <= j && j < len(raw) ==> acc(&raw[j], 1/4)
	// @ invariant 0 < n && n <= len(raw) && len(raw) <= n+2
	// @ invariant forall j int :: { &raw[j] } n <= j && j < len(raw) ==> raw[j] == '\r' || raw[j] == '\n'
	// @ invariant 0 <= i && i <= n
	// @ invariant forall j int :: { &raw[j] } 0 <= j && j < i ==> raw[j] >= 0x20 && raw[j] != 0x7f
	// @ decreases n - i
	for i := 0; i < n; i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return 0, false
		}
	}
	return n, true
}
