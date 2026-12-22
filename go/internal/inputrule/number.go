// +gobra

package inputrule

/*@
// skip is the end of the longest run of c bytes from i, allowing "_" when
// under is set.
ghost
requires 0 <= i && i <= len(s)
ensures i <= res && res <= len(s)
decreases len(s) - i
pure func skip(s string, i int, c Class, under bool) (res int) {
	return i < len(s) && (In(c, s[i]) || (under && s[i] == '_')) ? skip(s, i+1, c, under) : i
}

ghost
decreases
pure func signEnd(s string, i int) int {
	return 0 <= i && i < len(s) && (s[i] == '+' || s[i] == '-') ? i+1 : i
}

ghost
decreases
pure func digitAt(s string, i int) bool { return 0 <= i && i < len(s) && digitSpec(s[i]) }

ghost
requires 0 <= i && i <= len(s)
decreases
pure func exponentSpec(s string, i int) bool {
	return i == len(s) || ((s[i] == 'e' || s[i] == 'E') && digitAt(s, signEnd(s, i+1)) &&
		skip(s, signEnd(s, i+1), Digits, true) == len(s))
}

ghost
requires 0 <= i && i <= len(s)
decreases
pure func fractionSpec(s string, i int) bool {
	return digitAt(s, i) ?
		(let whole := skip(s, i, Digits, true) in
			whole < len(s) && s[whole] == '.' ? exponentSpec(s, skip(s, whole+1, Digits, true)) : exponentSpec(s, whole)) :
		(i < len(s) && s[i] == '.' && digitAt(s, i+1) && exponentSpec(s, skip(s, i+1, Digits, true)))
}

// DecimalSpec is [+-]?(D[D_]*(.[D_]*)?|.D[D_]*)([eE][+-]?D[D_]*)? over digits D.
ghost
decreases
pure func DecimalSpec(s string) bool { return fractionSpec(s, signEnd(s, 0)) }

ghost
requires 0 <= i && i <= len(s)
decreases
pure func versionTail(s string, i int) bool {
	return i == len(s) || (s[i] == '-' && i+1 < len(s) && RunSpec(s, i+1, len(s), VersionBytes))
}

// VersionSpec is D+.D+.D+(-[A-Za-z0-9.-]+)?.
ghost
decreases
pure func VersionSpec(s string) bool {
	return digitAt(s, 0) && (let a := skip(s, 0, Digits, false) in
		a < len(s) && s[a] == '.' && digitAt(s, a+1) && (let b := skip(s, a+1, Digits, false) in
			b < len(s) && s[b] == '.' && digitAt(s, b+1) && versionTail(s, skip(s, b+1, Digits, false))))
}
@*/

// @ requires 0 <= i && i <= len(s)
// @ ensures res == skip(s, i, c, under)
// @ ensures i <= res && res <= len(s)
// @ decreases
func runEnd(s string, i int, c Class, under bool) (res int) {
	// @ invariant i <= n && n <= len(s)
	// @ invariant skip(s, i, c, under) == skip(s, n, c, under)
	// @ decreases len(s) - n
	for n := i; n < len(s); n++ {
		if !member(c, s[n]) && !(under && s[n] == '_') {
			return n
		}
	}
	return len(s)
}

// @ ensures res == signEnd(s, i)
// @ decreases
func signed(s string, i int) (res int) {
	if 0 <= i && i < len(s) && (s[i] == '+' || s[i] == '-') {
		return i + 1
	}
	return i
}

// @ ensures res == digitAt(s, i)
// @ decreases
func hasDigit(s string, i int) (res bool) { return 0 <= i && i < len(s) && isDigit(s[i]) }

// @ requires 0 <= i && i <= len(s)
// @ ensures res == exponentSpec(s, i)
// @ decreases
func exponent(s string, i int) (res bool) {
	if i == len(s) {
		return true
	}
	if s[i] != 'e' && s[i] != 'E' {
		return false
	}
	at := signed(s, i+1)
	return hasDigit(s, at) && runEnd(s, at, Digits, true) == len(s)
}

// Decimal accepts a decimal number with "_" between digits. The names of
// infinity and not-a-number and the hexadecimal notation, which strconv also
// reads, are refused.
//
// @ ensures res == DecimalSpec(s)
// @ decreases
func Decimal(s string) (res bool) {
	i := signed(s, 0)
	if hasDigit(s, i) {
		whole := runEnd(s, i, Digits, true)
		if whole < len(s) && s[whole] == '.' {
			return exponent(s, runEnd(s, whole+1, Digits, true))
		}
		return exponent(s, whole)
	}
	return i < len(s) && s[i] == '.' && hasDigit(s, i+1) && exponent(s, runEnd(s, i+1, Digits, true))
}

/*@
ghost
decreases
pure func baseByte(base int, b byte) bool {
	return b == '_' || (base == 2 ? (b == '0' || b == '1') :
		base == 8 ? ('0' <= b && b <= '7') :
		base == 10 ? digitSpec(b) :
		base == 16 && hexSpec(b))
}

ghost
decreases
pure func prefixBase(s string, i int) int {
	return 0 <= i && i+1 < len(s) && s[i] == '0' ?
		(s[i+1] == 'b' ? 2 : s[i+1] == 'o' ? 8 : s[i+1] == 'x' ? 16 : 10) : 10
}
@*/

// @ ensures res == baseByte(base, b)
// @ decreases
func inBase(base int, b byte) (res bool) {
	if b == '_' {
		return true
	}
	switch base {
	case 2:
		return b == '0' || b == '1'
	case 8:
		return '0' <= b && b <= '7'
	case 10:
		return isDigit(b)
	case 16:
		return isHex(b)
	}
	return false
}

// @ ensures res == prefixBase(s, i)
// @ ensures res != 10 ==> 0 <= i && i+1 < len(s)
// @ decreases
func notation(s string, i int) (res int) {
	if i < 0 || i+1 >= len(s) || s[i] != '0' {
		return 10
	}
	if s[i+1] == 'b' {
		return 2
	}
	if s[i+1] == 'o' {
		return 8
	}
	if s[i+1] == 'x' {
		return 16
	}
	return 10
}

// Integer reads the YAML 1.2 integer notations with "_" between digits: an
// optional sign, then decimal digits or a 0b, 0o or 0x prefix. The digits
// start at from.
//
// @ ensures ok ==> base == prefixBase(s, signEnd(s, 0)) && from == signEnd(s, 0) + (base == 10 ? 0 : 2)
// @ ensures ok ==> 0 <= from && from < len(s) && (base == 10 ==> digitAt(s, from))
// @ ensures ok ==> forall i int :: { s[i] } from <= i && i < len(s) ==> baseByte(base, s[i])
// @ ensures !ok ==> base == 0 && from == 0
// @ decreases
func Integer(s string) (base, from int, ok bool) {
	at := signed(s, 0)
	kind := notation(s, at)
	start := at
	if kind != 10 {
		start = at + 2
	}
	if start >= len(s) || (kind == 10 && !isDigit(s[start])) {
		return 0, 0, false
	}
	// @ invariant 0 <= start && start <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } start <= j && j < i ==> baseByte(kind, s[j])
	// @ decreases len(s) - i
	for i := start; i < len(s); i++ {
		if !inBase(kind, s[i]) {
			return 0, 0, false
		}
	}
	return kind, start, true
}

// NegativeNumber accepts -D+ or -D*.D+, which argparse reads as a value and
// not as an option.
//
// @ ensures res == (0 < len(s) && s[0] == '-' && (let whole := skip(s, 1, Digits, false) in (whole == len(s) ? 1 < len(s) : (s[whole] == '.' && digitAt(s, whole+1) && skip(s, whole+1, Digits, false) == len(s)))))
// @ decreases
func NegativeNumber(s string) (res bool) {
	if len(s) == 0 || s[0] != '-' {
		return false
	}
	whole := runEnd(s, 1, Digits, false)
	if whole == len(s) {
		return len(s) > 1
	}
	return s[whole] == '.' && hasDigit(s, whole+1) && runEnd(s, whole+1, Digits, false) == len(s)
}

// Version accepts a release version, major.minor.patch with an optional
// pre-release suffix.
//
// @ ensures res == VersionSpec(s)
// @ decreases
func Version(s string) (res bool) {
	if !hasDigit(s, 0) {
		return false
	}
	a := runEnd(s, 0, Digits, false)
	if a >= len(s) || s[a] != '.' || !hasDigit(s, a+1) {
		return false
	}
	b := runEnd(s, a+1, Digits, false)
	if b >= len(s) || s[b] != '.' || !hasDigit(s, b+1) {
		return false
	}
	end := runEnd(s, b+1, Digits, false)
	if end == len(s) {
		return true
	}
	return s[end] == '-' && end+1 < len(s) && run(s, end+1, len(s), VersionBytes)
}
