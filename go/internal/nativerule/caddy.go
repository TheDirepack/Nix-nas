package nativerule

/*@
// CaddyReads holds when Caddy, reading at s[p] inside a token opened by mark,
// takes exactly v[i:] and then meets the closing mark at the very end of s.
// A double-quoted token escapes only the quote, and any other backslash stays
// in the value; a backquoted token has no escapes.
ghost
requires 0 <= p && 0 <= i && i <= len(v)
decreases len(v) - i
pure func CaddyReads(s seq[byte], p int, mark byte, v string, i int) bool {
	return i == len(v) ? (p == len(s)-1 && s[p] == mark) :
		p >= len(s)-1 ? false :
		(mark == '"' && s[p] == '\\') ? (s[p+1] == '"' && v[i] == '"' && CaddyReads(s, p+2, mark, v, i+1)) :
		(s[p] != mark && s[p] == v[i] && CaddyReads(s, p+1, mark, v, i+1))
}

ghost
decreases
pure func caddyByte(c byte, mark byte) (res seq[byte]) {
	return (c == '"' && mark == '"') ? seq[byte]{ '\\', '"' } : seq[byte]{ c }
}

ghost
requires 0 <= n && n <= len(v)
decreases n
pure func caddyText(v string, n int, mark byte) (res seq[byte]) {
	return n == 0 ? seq[byte]{} : caddyText(v, n-1, mark) ++ caddyByte(v[n-1], mark)
}

ghost
decreases
pure func plainFor(c byte, mark byte) bool {
	return mark == '"' ? c != '\\' : c != mark
}

ghost
requires mark == '"' || mark == '`'
requires forall j int :: { v[j] } 0 <= j && j < len(v) ==> plainFor(v[j], mark)
requires s == seq[byte]{ mark } ++ caddyText(v, len(v), mark) ++ seq[byte]{ mark }
ensures CaddyReads(s, 1, mark, v, 0)
decreases
func caddyReadsBack(s seq[byte], v string, mark byte) {
	rest := seq[byte]{ mark }
	i := len(v)
	invariant 0 <= i && i <= len(v)
	invariant len(rest) >= 1
	invariant s == seq[byte]{ mark } ++ caddyText(v, i, mark) ++ rest
	invariant CaddyReads(s, 1+len(caddyText(v, i, mark)), mark, v, i)
	decreases i
	for i > 0 {
		token := caddyByte(v[i-1], mark)
		p := 1 + len(caddyText(v, i-1, mark))
		assert plainFor(v[i-1], mark)
		assert caddyText(v, i, mark) == caddyText(v, i-1, mark) ++ token
		assert s == (seq[byte]{ mark } ++ caddyText(v, i-1, mark)) ++ (token ++ rest)
		assert s[p] == token[0]
		assert len(token) == 2 ==> s[p+1] == token[1]
		assert CaddyReads(s, p, mark, v, i-1)
		rest = token ++ rest
		i = i - 1
	}
	assert caddyText(v, 0, mark) == seq[byte]{}
}
@*/

// QuoteCaddy writes value as one quoted Caddyfile token. Caddy reads the token
// back as value, so no value can end the quotes or add an argument, a directive
// or a block. It refuses a value with both a backslash and a backquote, which
// neither quoting style can carry.
//
// @ ensures forall i int :: { &token[i] } 0 <= i && i < len(token) ==> acc(&token[i])
// @ ensures ok ==> len(token) >= 2 && (token[0] == '"' || token[0] == '`') && CaddyReads(seq(token), 1, token[0], value, 0)
// @ ensures !ok ==> len(token) == 0
// @ decreases
func QuoteCaddy(value string) (token []byte, ok bool) {
	mark := byte('"')
	if holds(value, '\\') {
		if holds(value, '`') {
			return nil, false
		}
		mark = '`'
	}
	token = make([]byte, 1, len(value)+2)
	token[0] = mark
	// @ assert seq(token) == seq[byte]{ mark }
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: { &token[j] } 0 <= j && j < len(token) ==> acc(&token[j])
	// @ invariant seq(token) == seq[byte]{ mark } ++ caddyText(value, i, mark)
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		// @ ghost done := seq(token)
		c := value[i]
		if c == '"' && mark == '"' {
			token = append( /*@ perm(1/2), @*/ token, '\\', '"')
			// @ assert seq(token) == done ++ seq[byte]{ '\\', '"' }
		} else {
			token = append( /*@ perm(1/2), @*/ token, c)
			// @ assert seq(token) == done ++ seq[byte]{ c }
		}
		// @ assert caddyText(value, i+1, mark) == caddyText(value, i, mark) ++ caddyByte(c, mark)
	}
	// @ ghost text := seq(token)
	token = append( /*@ perm(1/2), @*/ token, mark)
	// @ assert seq(token) == text ++ seq[byte]{ mark }
	// @ assert seq(token)[0] == mark
	// @ caddyReadsBack(seq(token), value, mark)
	return token, true
}

// @ ensures found == (exists i int :: { value[i] } 0 <= i && i < len(value) && value[i] == c)
// @ decreases
func holds(value string, c byte) (found bool) {
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: { value[j] } 0 <= j && j < i ==> value[j] != c
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		if value[i] == c {
			return true
		}
	}
	return false
}

// SafeCaddyWord accepts an address that Caddy reads as one unquoted token:
// printable ASCII without quotes, escapes, comments, braces or spaces.
//
// @ ensures safe == (len(value) > 0 && forall i int :: { value[i] } 0 <= i && i < len(value) ==> CaddyWordByte(value[i]))
// @ decreases
func SafeCaddyWord(value string) (safe bool) {
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: { value[j] } 0 <= j && j < i ==> CaddyWordByte(value[j])
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		if !CaddyWordByte(value[i]) {
			return false
		}
	}
	return len(value) > 0
}

// CaddyWordByte accepts printable ASCII that has no meaning to the Caddy lexer.
//
// @ ensures ok == (33 <= c && c <= 126 && c != '"' && c != 39 && c != 96 && c != 92 && c != '#' && c != '{' && c != '}')
// @ decreases
// @ pure
func CaddyWordByte(c byte) (ok bool) {
	return '!' <= c && c <= '~' && c != '"' && c != '\'' && c != '`' && c != '\\' && c != '#' && c != '{' && c != '}'
}

// SafeHeaderName accepts a letter or digit followed by letters, digits, "-",
// "_" and ".". In a header directive a leading +, -, ? or > is an operator and
// a backquote starts a quoted token, so none may appear.
//
// @ ensures safe == (len(name) > 0 && headerAlnum(name[0]) && forall i int :: { name[i] } 0 <= i && i < len(name) ==> headerAlnum(name[i]) || name[i] == '-' || name[i] == '_' || name[i] == '.')
// @ decreases
func SafeHeaderName(name string) (safe bool) {
	if len(name) == 0 || !headerAlnum(name[0]) {
		return false
	}
	// @ invariant 0 <= i && i <= len(name)
	// @ invariant forall j int :: { name[j] } 0 <= j && j < i ==> headerAlnum(name[j]) || name[j] == '-' || name[j] == '_' || name[j] == '.'
	// @ decreases len(name) - i
	for i := 0; i < len(name); i++ {
		if c := name[i]; !headerAlnum(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// @ ensures ok == ('0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z')
// @ decreases
// @ pure
func headerAlnum(c byte) (ok bool) {
	return '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
}
