package nativerule

/*@
// unitByte is the text that stands for one byte inside a quoted unit value.
ghost
decreases
ensures len(res) >= 1
ensures forall j int :: { res[j] } 0 <= j && j < len(res) ==> res[j] != 0 && res[j] != 10 && res[j] != 13
pure func unitByte(c byte, exec bool) (res seq[byte]) {
	return c == '%' ? seq[byte]{ '%', '%' } :
		c == '\\' ? seq[byte]{ '\\', '\\' } :
		c == '"' ? seq[byte]{ '\\', '"' } :
		c == 10 ? seq[byte]{ '\\', 'n' } :
		c == 13 ? seq[byte]{ '\\', 'r' } :
		c == 0 ? seq[byte]{ '\\', 'x', '0', '0' } :
		(c == '$' && exec) ? seq[byte]{ '$', '$' } : seq[byte]{ c }
}

ghost
requires 0 <= n && n <= len(v)
ensures forall j int :: { res[j] } 0 <= j && j < len(res) ==> res[j] != 0 && res[j] != 10 && res[j] != 13
decreases n
pure func unitText(v string, n int, exec bool) (res seq[byte]) {
	return n == 0 ? seq[byte]{} : unitText(v, n-1, exec) ++ unitByte(v[n-1], exec)
}

// UnitTokenLen and UnitTokenByte model how systemd reads one character inside
// a double-quoted unit value: specifiers start with %, C escapes with a
// backslash, and Exec lines also expand $. Zero means the character ends the
// quoted text or is anything but one literal byte.
ghost
requires 0 <= p && p < len(s)
decreases
pure func UnitTokenLen(s seq[byte], p int, exec bool) int {
	return (s[p] == '"' || s[p] == 0 || s[p] == 10 || s[p] == 13) ? 0 :
		(s[p] == '%' || (s[p] == '$' && exec)) ? ((p+1 < len(s) && s[p+1] == s[p]) ? 2 : 0) :
		s[p] == '\\' ? ((p+1 < len(s) && (s[p+1] == '\\' || s[p+1] == '"' || s[p+1] == 'n' || s[p+1] == 'r')) ? 2 : 0) : 1
}

ghost
requires 0 <= p && p < len(s) && UnitTokenLen(s, p, exec) > 0
decreases
pure func UnitTokenByte(s seq[byte], p int, exec bool) byte {
	return s[p] != '\\' ? s[p] : s[p+1] == 'n' ? 10 : s[p+1] == 'r' ? 13 : s[p+1]
}

// UnitReads holds when a reader at s[p] takes exactly v[i:] and then meets the
// closing quote at the very end of s.
ghost
requires 0 <= p && 0 <= i && i <= len(v)
decreases len(v) - i
pure func UnitReads(s seq[byte], p int, v string, i int, exec bool) bool {
	return i == len(v) ? (p == len(s)-1 && s[p] == '"') :
		(p < len(s) && UnitTokenLen(s, p, exec) > 0 && UnitTokenByte(s, p, exec) == v[i] &&
			UnitReads(s, p+UnitTokenLen(s, p, exec), v, i+1, exec))
}

ghost
requires forall j int :: { v[j] } 0 <= j && j < len(v) ==> v[j] != 0
requires s == seq[byte]{ '"' } ++ unitText(v, len(v), exec) ++ seq[byte]{ '"' }
ensures UnitReads(s, 1, v, 0, exec)
decreases
func unitReadsBack(s seq[byte], v string, exec bool) {
	rest := seq[byte]{ '"' }
	i := len(v)
	invariant 0 <= i && i <= len(v)
	invariant s == seq[byte]{ '"' } ++ unitText(v, i, exec) ++ rest
	invariant UnitReads(s, 1+len(unitText(v, i, exec)), v, i, exec)
	decreases i
	for i > 0 {
		token := unitByte(v[i-1], exec)
		p := 1 + len(unitText(v, i-1, exec))
		assert unitText(v, i, exec) == unitText(v, i-1, exec) ++ token
		assert s == (seq[byte]{ '"' } ++ unitText(v, i-1, exec)) ++ (token ++ rest)
		assert s[p] == token[0]
		assert len(token) == 2 ==> s[p+1] == token[1]
		assert UnitTokenLen(s, p, exec) == len(token)
		assert UnitTokenByte(s, p, exec) == v[i-1]
		rest = token ++ rest
		i = i - 1
	}
	assert unitText(v, 0, exec) == seq[byte]{}
}
@*/

// QuoteUnit writes value as one double-quoted word of a systemd unit file, or
// of an Exec line when exec is set. systemd reads the word back as value, so no
// value can end the quotes, add a word or a line, or name a specifier. Path
// directives do not decode \n and \r, so refuse line breaks before quoting one.
//
// @ ensures forall i int :: { &line[i] } 0 <= i && i < len(line) ==> acc(&line[i])
// @ ensures len(line) >= 2 && line[0] == '"'
// @ ensures forall i int :: { &line[i] } 0 <= i && i < len(line) ==> line[i] != 0 && line[i] != 10 && line[i] != 13
// @ ensures (forall i int :: { value[i] } 0 <= i && i < len(value) ==> value[i] != 0) ==> UnitReads(seq(line), 1, value, 0, exec)
// @ decreases
func QuoteUnit(value string, exec bool) (line []byte) {
	line = make([]byte, 1, len(value)+2)
	line[0] = '"'
	// @ assert seq(line) == seq[byte]{ '"' }
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: { &line[j] } 0 <= j && j < len(line) ==> acc(&line[j])
	// @ invariant seq(line) == seq[byte]{ '"' } ++ unitText(value, i, exec)
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		// @ ghost done := seq(line)
		c := value[i]
		switch {
		case c == '%' || c == '\\' || c == '$' && exec:
			line = append( /*@ perm(1/2), @*/ line, c, c)
			// @ assert seq(line) == done ++ seq[byte]{ c, c }
		case c == '"':
			line = append( /*@ perm(1/2), @*/ line, '\\', '"')
			// @ assert seq(line) == done ++ seq[byte]{ '\\', '"' }
		case c == '\n':
			line = append( /*@ perm(1/2), @*/ line, '\\', 'n')
			// @ assert seq(line) == done ++ seq[byte]{ '\\', 'n' }
		case c == '\r':
			line = append( /*@ perm(1/2), @*/ line, '\\', 'r')
			// @ assert seq(line) == done ++ seq[byte]{ '\\', 'r' }
		case c == 0:
			line = append( /*@ perm(1/2), @*/ line, '\\', 'x', '0', '0')
			// @ assert seq(line) == done ++ seq[byte]{ '\\', 'x', '0', '0' }
		default:
			line = append( /*@ perm(1/2), @*/ line, c)
			// @ assert seq(line) == done ++ seq[byte]{ c }
		}
		// @ assert unitText(value, i+1, exec) == unitText(value, i, exec) ++ unitByte(c, exec)
	}
	// @ ghost text := seq(line)
	line = append( /*@ perm(1/2), @*/ line, '"')
	// @ assert seq(line) == text ++ seq[byte]{ '"' }
	/*@
	ghost if forall i int :: { value[i] } 0 <= i && i < len(value) ==> value[i] != 0 {
		unitReadsBack(seq(line), value, exec)
	}
	@*/
	return line
}
