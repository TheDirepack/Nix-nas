// +gobra

// @ dup pkgInvariant ErrPasswordEmpty != nil && ErrPasswordTooLong != nil

package secret

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"golang.org/x/text/cases"
)

// MaxLineRunes bounds every secret line this appliance reads.
const MaxLineRunes = 4096

// LineError classifies a rejected secret line. The variants are exhaustive.
type LineError int

const (
	// LineMissing means input ended before a newline-terminated line.
	LineMissing LineError = iota
	// LineTooLong means the line exceeded MaxLineRunes.
	LineTooLong
	// LineEmpty means the line held no characters.
	LineEmpty
	// LineMalformed means NUL or invalid UTF-8.
	LineMalformed
)

/*@
pred (e LineError) ErrorMem() { true }

ghost
requires acc(e.ErrorMem(), _)
decreases
pure func (e LineError) IsDuplicableMem() bool { return true }

ghost
preserves e.ErrorMem()
ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
ensures e.IsDuplicableMem() ==> e.ErrorMem()
decreases
func (e LineError) Duplicate() {
	fold e.ErrorMem()
}

LineError implements error
@*/

// Error describes the validation failure.
//
// @ preserves e.ErrorMem()
// @ ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
// @ decreases
func (e LineError) Error() string {
	switch e {
	case LineMissing:
		return "secret line is missing"
	case LineTooLong:
		return fmt.Sprintf("secret line exceeds %d characters", MaxLineRunes)
	case LineEmpty:
		return "secret line is empty"
	case LineMalformed:
		return "secret line is malformed"
	}
	return "secret line is invalid"
}

/*@
ghost
decreases len(b)
pure func leadBytes(b seq[byte]) int {
	return len(b) == 0 ? 0 : leadBytes(b[:len(b)-1]) + (b[len(b)-1] & 0xC0 != 0x80 ? 1 : 0)
}

ghost
requires acc(s.Mem(), _)
decreases
pure func (s Secret) RuneCountSpec() int {
	return unfolding acc(s.Mem(), _) in utf8.RuneCount(s.b == nil ? []byte(nil) : s.b.data)
}

ghost
requires acc(s.Mem(), _)
decreases
pure func (s Secret) ValidSpec() bool {
	return unfolding acc(s.Mem(), _) in utf8.Valid(s.b == nil ? []byte(nil) : s.b.data)
}

ghost
requires acc(s.Mem(), _)
decreases
pure func (s Secret) HasControlSpec() bool {
	return exists i int :: { s.View()[i] } 0 <= i && i < len(s.View()) && (s.View()[i] < 0x20 || s.View()[i] == 0x7f)
}
@*/

// @ requires forall i int :: { &buf[i] } 0 <= i && i < len(buf) ==> acc(&buf[i])
// @ ensures res.Mem() && res.View() == seq[byte]{} && err === e
// @ decreases
func failLine(buf []byte, e error) (res Secret, err error) {
	zero(buf)
	// @ fold Secret{}.Mem()
	return Secret{}, e
}

// ReadLine reads one newline-terminated line of at most maxRunes UTF-8
// characters. It never buffers past the newline, so later reads on r see the
// following line. The newline is not part of the secret.
//
// @ requires r != nil && r.Mem() && 0 < maxRunes && maxRunes <= MaxLineRunes
// @ ensures r.Mem() && res.Mem()
// @ ensures err != nil ==> res.View() == seq[byte]{}
// @ ensures err == nil ==> 0 < len(res.View()) && len(res.View()) <= maxRunes*utf8.UTFMax
// @ ensures err == nil ==> leadBytes(res.View()) <= maxRunes
// @ ensures err == nil ==> forall i int :: { res.View()[i] } 0 <= i && i < len(res.View()) ==> res.View()[i] != 0 && res.View()[i] != '\n'
// @ decreases
func ReadLine(r io.ByteReader, maxRunes int) (res Secret, err error) {
	buf := make([]byte, 0, 64)
	runes := 0
	// @ invariant r.Mem()
	// @ invariant forall i int :: { &buf[i] } 0 <= i && i < len(buf) ==> acc(&buf[i])
	// @ invariant 0 <= len(buf) && len(buf) <= maxRunes*utf8.UTFMax
	// @ invariant runes == leadBytes(seq(buf)) && runes <= maxRunes
	// @ invariant forall i int :: { buf[i] } 0 <= i && i < len(buf) ==> buf[i] != 0 && buf[i] != '\n'
	// @ decreases maxRunes*utf8.UTFMax - len(buf)
	for {
		c, err := r.ReadByte()
		if err != nil {
			return failLine(buf, LineMissing)
		}
		if c == '\n' {
			break
		}
		if c == 0 {
			return failLine(buf, LineMalformed)
		}
		if len(buf) == maxRunes*utf8.UTFMax {
			return failLine(buf, LineTooLong)
		}
		if c&0xC0 != 0x80 {
			runes++
			if runes > maxRunes {
				return failLine(buf, LineTooLong)
			}
		}
		if len(buf) == cap(buf) {
			// @ assert 0 <= cap(buf) && 2*cap(buf) <= 2*MaxLineRunes*utf8.UTFMax
			// @ ghost beforeGrow := seq(buf)
			grown := make([]byte, len(buf), 2*cap(buf))
			copy(grown, buf /*@, perm(1/2) @*/)
			// @ assert seq(grown) == beforeGrow
			zero(buf)
			buf = grown
		}
		// @ ghost prev := seq(buf)
		buf = append( /*@ perm(1/2), @*/ buf, c)
		// @ assert len(seq(buf)) == len(prev)+1 && seq(buf)[:len(buf)-1] == prev && seq(buf)[len(buf)-1] == c
	}
	if !utf8.Valid(buf) {
		return failLine(buf, LineMalformed)
	}
	if len(buf) == 0 {
		return failLine(buf, LineEmpty)
	}
	return FromBytes(buf), nil
}

// RuneCount is the number of UTF-8 characters, the unit Python's len() uses.
//
// @ requires acc(s.Mem(), 1/32)
// @ ensures acc(s.Mem(), 1/32) && res == s.RuneCountSpec() && 0 <= res && res <= len(s.View())
// @ decreases
func (s Secret) RuneCount() (res int) {
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/32)
	res = utf8.RuneCount(b)
	// @ fold acc(s.Mem(), 1/32)
	return res
}

// @ requires acc(s.Mem(), 1/32)
// @ ensures acc(s.Mem(), 1/32) && res == s.ValidSpec()
// @ decreases
func (s Secret) validUTF8() (res bool) {
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/32)
	res = utf8.Valid(b)
	// @ fold acc(s.Mem(), 1/32)
	return res
}

// HasControl reports C0 control characters or DEL.
//
// @ requires acc(s.Mem(), 1/32)
// @ ensures acc(s.Mem(), 1/32) && res == s.HasControlSpec()
// @ decreases
func (s Secret) HasControl() (res bool) {
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/32)
	// @ invariant s.b != nil ==> acc(s.b, 1/32) && (s.b.destroyed ==> s.b.data == nil)
	// @ invariant b === (s.b == nil ? []byte(nil) : s.b.data)
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], 1/32)
	// @ invariant len(b) > 0 ==> 0 <= i0 && i0 <= len(b)
	// @ invariant len(b) > 0 ==> forall j int :: { b[j] } 0 <= j && j < i0 ==> b[j] >= 0x20 && b[j] != 0x7f
	// @ decreases len(b) - i0
	for _, c := range b /*@ with i0 @*/ {
		if c < 0x20 || c == 0x7f {
			// @ ghost bs := seq(b)
			// @ fold acc(s.Mem(), 1/32)
			// @ assert s.View() == bs
			return true
		}
	}
	// @ ghost bs := seq(b)
	// @ fold acc(s.Mem(), 1/32)
	// @ assert s.View() == bs
	return false
}

// KeePassPassword is a nonempty, bounded, single-line database password.
type KeePassPassword struct{ s Secret }

// ErrPasswordEmpty and ErrPasswordTooLong are the KeePass password bounds.
var (
	ErrPasswordEmpty   = errors.New("The KeePass database password cannot be empty.")
	ErrPasswordTooLong = fmt.Errorf("The KeePass database password exceeds %d characters.", MaxLineRunes)
)

// NewKeePassPassword applies the shared bounds.
//
// @ requires acc(s.Mem(), 1/16)
// @ ensures acc(s.Mem(), 1/16)
// @ ensures err == nil ==> res.Inner() == s
// @ ensures err == nil ==> 0 < len(s.View()) && s.RuneCountSpec() <= MaxLineRunes && s.ValidSpec()
// @ ensures err == nil ==> forall i int :: { s.View()[i] } 0 <= i && i < len(s.View()) ==> s.View()[i] != '\n' && s.View()[i] != 0
// @ decreases
func NewKeePassPassword(s Secret) (res KeePassPassword, err error) {
	// @ openDupPkgInv
	switch {
	case s.Empty():
		return KeePassPassword{}, ErrPasswordEmpty
	case s.RuneCount() > MaxLineRunes:
		return KeePassPassword{}, ErrPasswordTooLong
	case s.indexByte('\n') >= 0 || s.indexByte(0) >= 0:
		return KeePassPassword{}, LineMalformed
	case !s.validUTF8():
		return KeePassPassword{}, LineMalformed
	}
	return KeePassPassword{s: s}, nil
}

/*@
ghost
decreases
pure func (p KeePassPassword) Inner() Secret { return p.s }
@*/

// @ ensures res == p.Inner()
// @ decreases
// @ pure
func (p KeePassPassword) secret() (res Secret) { return p.s }

// Destroy zeroises the password.
//
// @ requires p.Inner().Mem()
// @ ensures p.Inner().Mem() && p.Inner().View() == seq[byte]{}
// @ decreases
func (p KeePassPassword) Destroy() { p.s.Destroy() }

// Strength floor for a KeePass database password that is created by setup.
const (
	KeePassMinLength   = 16
	KeePassMinDistinct = 6
)

// StrengthError is a rejected strength rule; the variants are exhaustive.
type StrengthError int

const (
	// TooShort is fewer than KeePassMinLength characters.
	TooShort StrengthError = iota
	// TooFewDistinct is fewer than KeePassMinDistinct different characters.
	TooFewDistinct
	// SameAsAdministrator matches the administrator password case-insensitively.
	SameAsAdministrator
)

/*@
pred (e StrengthError) ErrorMem() { true }

ghost
requires acc(e.ErrorMem(), _)
decreases
pure func (e StrengthError) IsDuplicableMem() bool { return true }

ghost
preserves e.ErrorMem()
ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
ensures e.IsDuplicableMem() ==> e.ErrorMem()
decreases
func (e StrengthError) Duplicate() {
	fold e.ErrorMem()
}

StrengthError implements error
@*/

// Error describes the validation failure.
//
// @ preserves e.ErrorMem()
// @ ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
// @ decreases
func (e StrengthError) Error() string {
	switch e {
	case TooShort:
		return fmt.Sprintf("KeePass database password must contain at least %d characters", KeePassMinLength)
	case TooFewDistinct:
		return fmt.Sprintf("KeePass database password must use at least %d different characters", KeePassMinDistinct)
	case SameAsAdministrator:
		return "KeePass database password must differ from the administrator password"
	}
	return "KeePass database password is too weak"
}

// StrongKeePassPassword can only be obtained from NewStrongKeePassPassword.
type StrongKeePassPassword struct{ p KeePassPassword }

/*@
ghost
decreases
pure func foldEqualSpec(a, b seq[byte]) bool
@*/

// NewStrongKeePassPassword enforces the setup strength floor. administrator
// may be nil when no administrator password is being set.
//
// @ requires acc(p.Inner().Mem(), 1/16)
// @ requires administrator != nil ==> acc(administrator, 1/16) && acc((*administrator).Mem(), 1/16)
// @ ensures acc(p.Inner().Mem(), 1/16)
// @ ensures administrator != nil ==> acc(administrator, 1/16) && acc((*administrator).Mem(), 1/16)
// @ ensures err == nil ==> res.Inner() == p.Inner()
// @ ensures err == nil ==> p.Inner().RuneCountSpec() >= KeePassMinLength
// @ ensures err == nil && administrator != nil ==> !foldEqualSpec(p.Inner().View(), (*administrator).View())
// @ decreases
func NewStrongKeePassPassword(p KeePassPassword, administrator *Secret) (res StrongKeePassPassword, err error) {
	b := p.s.bytes()
	// @ unfold acc(p.s.Mem(), 1/16)
	if utf8.RuneCount(b) < KeePassMinLength {
		// @ fold acc(p.s.Mem(), 1/16)
		return StrongKeePassPassword{}, TooShort
	}
	distinct := map[rune]struct{}{}
	// @ invariant p.s.b != nil ==> acc(p.s.b, 1/32)
	// @ invariant b === (p.s.b == nil ? []byte(nil) : p.s.b.data)
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], 1/32)
	// @ invariant acc(distinct)
	// @ invariant 0 <= i && i <= len(b)
	// @ decreases len(b) - i
	for i := 0; i < len(b); {
		// @ assert forall k int :: { &b[i:][k] } 0 <= k && k < len(b)-i ==> &b[i:][k] == &b[i+k]
		r, size := utf8.DecodeRune(b[i:])
		distinct[r] = struct{}{}
		i += size
	}
	if len(distinct) < KeePassMinDistinct {
		// @ fold acc(p.s.Mem(), 1/16)
		return StrongKeePassPassword{}, TooFewDistinct
	}
	// @ assert len(distinct) >= KeePassMinDistinct
	if administrator != nil {
		adminB := administrator.bytes()
		// @ unfold acc((*administrator).Mem(), 1/16)
		eq := foldEqual(b, adminB)
		// @ fold acc((*administrator).Mem(), 1/16)
		if eq {
			// @ fold acc(p.s.Mem(), 1/16)
			return StrongKeePassPassword{}, SameAsAdministrator
		}
	}
	// @ fold acc(p.s.Mem(), 1/16)
	return StrongKeePassPassword{p: p}, nil
}

// Password widens to the plain password type.
//
// @ ensures res == s.p
// @ decreases
func (s StrongKeePassPassword) Password() (res KeePassPassword) { return s.p }

/*@
ghost
decreases
pure func (s StrongKeePassPassword) Inner() Secret { return s.p.s }
@*/

// @ ensures res == s.Inner()
// @ decreases
// @ pure
func (s StrongKeePassPassword) secret() (res Secret) { return s.p.s }

// foldEqual is full Unicode case folding, matching Python's str.casefold.
//
// @ trusted
// @ requires forall i int :: { &a[i] } 0 <= i && i < len(a) ==> acc(&a[i], 1/64)
// @ requires forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/64)
// @ ensures forall i int :: { &a[i] } 0 <= i && i < len(a) ==> acc(&a[i], 1/64)
// @ ensures forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/64)
// @ ensures res == foldEqualSpec(seq(a), seq(b))
// @ decreases _
func foldEqual(a, b []byte) (res bool) {
	fa := cases.Fold().Bytes(a)
	fb := cases.Fold().Bytes(b)
	defer clear(fa)
	defer clear(fb)
	return subtle.ConstantTimeCompare(fa, fb) == 1
}
