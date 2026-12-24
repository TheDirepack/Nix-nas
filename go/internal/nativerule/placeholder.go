package nativerule

// RequestPlaceholder is the only Caddy placeholder namespace a header value
// may use: values derived from the request being proxied. Other namespaces,
// such as {env.*} and {file.*}, would copy server secrets to the upstream.
const RequestPlaceholder = "{http.request."

/*@
// RequestPlaceholderAt holds when s[i:] begins with RequestPlaceholder.
ghost
decreases
pure func RequestPlaceholderAt(s string, i int) bool {
	return 0 <= i && i+14 <= len(s) && s[i:i+14] == RequestPlaceholder
}
@*/

// SafeHeaderValue accepts a Caddy header value without NUL, LF or CR bytes
// in which every "{" opens a request placeholder.
//
// @ ensures allowed ==> forall i int :: { value[i] } 0 <= i && i < len(value) ==> value[i] != 0 && value[i] != 10 && value[i] != 13
// @ ensures allowed ==> forall i int :: { value[i] } 0 <= i && i < len(value) && value[i] == '{' ==> RequestPlaceholderAt(value, i)
// @ decreases
func SafeHeaderValue(value string) (allowed bool) {
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: { value[j] } 0 <= j && j < i ==> value[j] != 0 && value[j] != 10 && value[j] != 13
	// @ invariant forall j int :: { value[j] } 0 <= j && j < i && value[j] == '{' ==> RequestPlaceholderAt(value, j)
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case 0, '\n', '\r':
			return false
		case '{':
			if len(value)-i < len(RequestPlaceholder) || value[i:i+len(RequestPlaceholder)] != RequestPlaceholder {
				return false
			}
		}
	}
	return true
}
