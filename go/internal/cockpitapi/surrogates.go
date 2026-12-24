// +gobra

package cockpitapi

// ValidSurrogateEscapes reports whether every \uD800-\uDFFF escape in valid
// JSON text forms a high/low pair. encoding/json would otherwise replace an
// unpaired escape with U+FFFD and silently turn a password into a different
// credential.
//
// @ preserves forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
// @ decreases
func ValidSurrogateEscapes(data []byte) bool {
	i := 0
	// @ invariant 0 <= i
	// @ invariant forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
	// @ decreases len(data) - i
	for i < len(data) {
		if data[i] != '\\' {
			i++
			continue
		}
		if i+1 >= len(data) {
			return false
		}
		if data[i+1] != 'u' {
			i += 2
			continue
		}
		code, ok := hex4(data, i+2)
		if !ok {
			return false
		}
		switch {
		case code >= 0xD800 && code <= 0xDBFF:
			if i+12 > len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
				return false
			}
			lowSurrogate, ok := hex4(data, i+8)
			if !ok || lowSurrogate < 0xDC00 || lowSurrogate > 0xDFFF {
				return false
			}
			i += 12
		case code >= 0xDC00 && code <= 0xDFFF:
			return false
		default:
			i += 6
		}
	}
	return true
}

// @ requires at >= 0
// @ preserves forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
// @ decreases
func hex4(data []byte, at int) (value int, ok bool) {
	if at+4 > len(data) {
		return 0, false
	}
	// @ invariant 0 <= k && k <= 4
	// @ invariant forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j], _)
	// @ decreases 4 - k
	for k := 0; k < 4; k++ {
		c := data[at+k]
		var digit int
		switch {
		case '0' <= c && c <= '9':
			digit = int(c - '0')
		case 'a' <= c && c <= 'f':
			digit = int(c-'a') + 10
		case 'A' <= c && c <= 'F':
			digit = int(c-'A') + 10
		default:
			return 0, false
		}
		value = value*16 + digit
	}
	return value, true
}
