// +gobra

package secret

import (
	"errors"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

/*@
// TextSpec holds for a secret that reads back unchanged from a line or a JSON
// string.
ghost
requires acc(s.Mem(), _)
decreases
pure func (s Secret) TextSpec() bool { return !s.HasControlSpec() && s.ValidSpec() }

ghost
decreases
pure func mustEscape(c byte) bool { return c == '"' || c == '\\' }

ghost
decreases len(b)
pure func escaped(b seq[byte]) seq[byte] {
	return len(b) == 0 ? seq[byte]{} :
		escaped(b[:len(b)-1]) ++ (mustEscape(b[len(b)-1]) ? seq[byte]{ '\\', b[len(b)-1] } : seq[byte]{ b[len(b)-1] })
}
@*/

// @ requires acc(s.Mem(), 1/16)
// @ ensures acc(s.Mem(), 1/16) && res == s.TextSpec()
// @ decreases
func (s Secret) isText() (res bool) { return !s.HasControl() && s.validUTF8() }

// Builder assembles one child stdin document from literal JSON and secret
// strings. The assembled bytes leave the process only as a Payload.
type Builder struct{ out []byte }

/*@
pred (b *Builder) Mem() {
	acc(b) && forall i int :: { &b.out[i] } 0 <= i && i < len(b.out) ==> acc(&b.out[i])
}

ghost
requires acc(b.Mem(), _)
decreases
pure func (b *Builder) View() seq[byte] { return unfolding acc(b.Mem(), _) in seq(b.out) }
@*/

// NewBuilder returns an empty builder.
//
// @ ensures res.Mem() && res.View() == seq[byte]{}
// @ decreases
func NewBuilder() (res *Builder) {
	res = &Builder{}
	// @ fold res.Mem()
	return res
}

// Literal appends non-secret text.
//
// @ requires b.Mem()
// @ ensures b.Mem() && b.View() == old(b.View()) ++ strSeq(text)
// @ decreases
func (b *Builder) Literal(text string) {
	// @ unfold b.Mem()
	b.out = Lit(text).appendTo(b.out)
	// @ fold b.Mem()
}

// JSONString appends the secret as a JSON string. Text without control
// characters needs escapes only for a quote and a backslash.
//
// @ requires b.Mem() && acc(s.Mem(), 1/8)
// @ ensures b.Mem() && acc(s.Mem(), 1/8)
// @ ensures (err == nil) == s.TextSpec()
// @ ensures err != nil ==> b.View() == old(b.View())
// @ ensures err == nil ==> b.View() == old(b.View()) ++ seq[byte]{ '"' } ++ escaped(s.View()) ++ seq[byte]{ '"' }
// @ decreases
func (b *Builder) JSONString(s Secret) (err error) {
	if !s.isText() {
		return errNotText()
	}
	value := s.bytes()
	// @ unfold b.Mem()
	// @ unfold acc(s.Mem(), 1/16)
	b.out = appendQuoted(b.out, value)
	// @ fold acc(s.Mem(), 1/16)
	// @ fold b.Mem()
	return nil
}

// errNotText rejects a secret that a text format cannot carry unchanged.
//
// @ ensures err != nil
// @ decreases
func errNotText() (err error) {
	return errors.New("secret must be UTF-8 text without control characters")
}

// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ requires forall i int :: { &value[i] } 0 <= i && i < len(value) ==> acc(&value[i], 1/64)
// @ ensures forall i int :: { &value[i] } 0 <= i && i < len(value) ==> acc(&value[i], 1/64)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(value) == old(seq(value))
// @ ensures seq(res) == old(seq(dst)) ++ seq[byte]{ '"' } ++ escaped(seq(value)) ++ seq[byte]{ '"' }
// @ decreases
func appendQuoted(dst, value []byte) (res []byte) {
	// @ ghost dst0 := seq(dst)
	// @ ghost value0 := seq(value)
	res = append( /*@ perm(1/2), @*/ grow(dst, 1), '"')
	// @ assert seq(res) == dst0 ++ seq[byte]{ '"' }
	res = appendEscaped(res, value)
	// @ assert seq(res) == dst0 ++ seq[byte]{ '"' } ++ escaped(value0)
	res = append( /*@ perm(1/2), @*/ res, '"')
	return res
}

// appendEscaped leaves room for a closing quote.
//
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ requires forall i int :: { &value[i] } 0 <= i && i < len(value) ==> acc(&value[i], 1/64)
// @ ensures forall i int :: { &value[i] } 0 <= i && i < len(value) ==> acc(&value[i], 1/64)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(value) == old(seq(value))
// @ ensures seq(res) == old(seq(dst)) ++ escaped(seq(value))
// @ decreases
func appendEscaped(dst, value []byte) (res []byte) {
	// @ ghost dst0 := seq(dst)
	// @ ghost value0 := seq(value)
	res = grow(dst, 2*len(value)+1)
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
	// @ invariant forall j int :: { &value[j] } 0 <= j && j < len(value) ==> acc(&value[j], 1/64)
	// @ invariant seq(value) == value0
	// @ invariant seq(res) == dst0 ++ escaped(value0[:i])
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		c := value[i]
		// @ ghost done := escaped(value0[:i])
		// @ assert value0[:i+1][:i] == value0[:i] && value0[:i+1][i] == c
		if c == '"' || c == '\\' {
			res = append( /*@ perm(1/2), @*/ res, '\\', c)
			// @ assert escaped(value0[:i+1]) == done ++ seq[byte]{ '\\', c }
		} else {
			res = append( /*@ perm(1/2), @*/ res, c)
			// @ assert escaped(value0[:i+1]) == done ++ seq[byte]{ c }
		}
	}
	// @ assert value0[:len(value)] == value0
	return res
}

// Payload moves the accumulated bytes into a Payload and empties the builder.
//
// @ requires b.Mem()
// @ ensures b.Mem() && b.View() == seq[byte]{}
// @ ensures res.Inner().Mem() && res.Inner().View() == old(b.View())
// @ decreases
func (b *Builder) Payload() (res Payload) {
	// @ unfold b.Mem()
	res = Payload{s: FromBytes(b.out)}
	b.out = nil
	// @ fold b.Mem()
	return res
}

// Wipe discards the accumulated bytes without producing a Payload.
//
// @ requires b.Mem()
// @ ensures b.Mem() && b.View() == seq[byte]{}
// @ decreases
func (b *Builder) Wipe() {
	// @ unfold b.Mem()
	zero(b.out)
	b.out = nil
	// @ fold b.Mem()
}

// LoginLine renders the single "account:password" line that chpasswd reads.
// Text holds no line break, so a password cannot set another account's, and
// an account name holds no colon.
//
// @ requires user.IsValid() && acc(password.Mem(), 1/8)
// @ ensures acc(password.Mem(), 1/8)
// @ ensures (err == nil) == password.TextSpec()
// @ ensures err == nil ==> res.Inner().Mem() && res.Inner().View() == strSeq(user.String() + ":") ++ password.View() ++ strSeq("\n")
// @ decreases
func LoginLine(user syspath.Account, password Secret) (res Payload, err error) {
	if !password.isText() {
		return Payload{}, errNotText()
	}
	out := Lit(user.String() + ":").appendTo(nil)
	out = password.appendRaw(out)
	out = Lit("\n").appendTo(out)
	return Payload{s: FromBytes(out)}, nil
}
