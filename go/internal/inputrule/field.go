// +gobra

package inputrule

import "github.com/TheDirepack/Nix-nas/go/internal/syspath"

/*@
ghost
decreases
pure func lineByte(b byte) bool { return b >= 0x20 && b != 0x7f }

// LineSpec holds for nonempty text of one line without control bytes.
ghost
decreases
pure func LineSpec(s string) bool {
	return 0 < len(s) && forall i int :: { s[i] } 0 <= i && i < len(s) ==> lineByte(s[i])
}

// MailSpec splits an address at its only "@", with a dot inside the domain.
ghost
decreases
pure func MailSpec(s string, at, dot int) bool {
	return LineSpec(s) && absent(s, ' ', 0, len(s)) && 0 < at && at+1 < dot && dot+1 < len(s) &&
		s[at] == '@' && s[dot] == '.' && absent(s, '@', 0, at) && absent(s, '@', at+1, len(s))
}
@*/

// Line accepts one nonempty line. A value with a line break could add a record
// to a file or a header that carries it.
//
// @ ensures res == LineSpec(s)
// @ decreases
func Line(s string) (res bool) {
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> lineByte(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return len(s) > 0
}

// BasicPassword accepts a password that HTTP basic authentication can carry:
// one line without the ":" that would end the user name.
//
// @ ensures res == (LineSpec(s) && absent(s, ':', 0, len(s)))
// @ decreases
func BasicPassword(s string) (res bool) { return Line(s) && indexFrom(s, ':', 0) == len(s) }

// Mail accepts the address shape local@domain.tld without blanks.
//
// @ ensures ok ==> MailSpec(s, at, dot)
// @ decreases
func Mail(s string) (ok bool /*@, ghost at int, ghost dot int @*/) {
	if !Line(s) || indexFrom(s, ' ', 0) != len(s) {
		return false /*@, 0, 0 @*/
	}
	sign := indexFrom(s, '@', 0)
	if sign == 0 || sign == len(s) || indexFrom(s, '@', sign+1) != len(s) || sign+2 >= len(s) {
		return false /*@, 0, 0 @*/
	}
	period := indexFrom(s, '.', sign+2)
	return period+1 < len(s) /*@, sign, period @*/
}

// DevicePath accepts a clean path below /dev. Two spellings of one path
// cannot both be admitted, so a list check finds a repeated device.
//
// @ ensures res == (syspath.CleanSpec(s) && 5 < len(s) && s[:5] == "/dev/")
// @ decreases
func DevicePath(s string) (res bool) {
	if _, err := syspath.NewAbs(s); err != nil {
		return false
	}
	return len(s) > 5 && s[:5] == "/dev/"
}
