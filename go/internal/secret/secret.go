// +gobra

// Package secret is the only package that can observe secret bytes.
//
// Every other package handles secrets through the opaque types defined here.
// They redact themselves under fmt, encoding/json, encoding.TextMarshaler and
// log/slog, and they leave the process only through the sinks in sink.go
// and http.go: a child's stdin pipe, a new private file inside an os.Root, an
// HTTP header or body, or an explicit disclosure to this process's stdout for
// the commands whose contract is to print a secret.
package secret

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
)

// Redacted is what every formatting path prints instead of secret bytes.
const Redacted = "[REDACTED]"

// ErrDestroyed reports use of a secret after Destroy.
var ErrDestroyed = errors.New("secret: value was destroyed")

type box struct {
	data      []byte
	destroyed bool
}

// Secret is an opaque byte string. Copies share one backing buffer, so
// Destroy on any copy zeroises every copy.
type Secret struct {
	b *box
}

/*@
pred (s Secret) Mem() {
	s.b != nil ==> (acc(s.b) &&
		(s.b.destroyed ==> s.b.data == nil) &&
		forall i int :: { &s.b.data[i] } 0 <= i && i < len(s.b.data) ==> acc(&s.b.data[i]))
}

ghost
requires acc(s.Mem(), _)
decreases
pure func (s Secret) data() []byte {
	return unfolding acc(s.Mem(), _) in (s.b == nil ? []byte(nil) : s.b.data)
}

ghost
requires acc(s.Mem(), _)
decreases
pure func (s Secret) View() seq[byte] {
	return unfolding acc(s.Mem(), _) in (s.b == nil ? seq[byte]{} : seq(s.b.data))
}

ghost
ensures res == s
decreases
pure func (s Secret) Inner() (res Secret) { return s }

ghost
ensures len(res) == len(s)
ensures forall i int :: { res[i] } 0 <= i && i < len(s) ==> res[i] == s[i]
decreases
pure func strSeq(s string) (res seq[byte]) {
	return strPrefix(s, len(s))
}

ghost
requires 0 <= n && n <= len(s)
ensures len(res) == n
ensures forall i int :: { res[i] } 0 <= i && i < n ==> res[i] == s[i]
decreases n
pure func strPrefix(s string, n int) (res seq[byte]) {
	return n == 0 ? seq[byte]{} : strPrefix(s, n-1) ++ seq[byte]{ s[n-1] }
}
@*/

// @ requires forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i])
// @ ensures forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i]) && b[i] == 0
// @ decreases
func zero(b []byte) {
	// @ invariant 0 <= i && i <= len(b)
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j])
	// @ invariant forall j int :: { b[j] } 0 <= j && j < i ==> b[j] == 0
	// @ decreases len(b) - i
	for i := 0; i < len(b); i++ {
		b[i] = 0
	}
}

// grow makes room for n more bytes, so that the append that follows cannot
// move the buffer and leave a copy behind. A buffer it replaces is zeroised.
//
// @ requires 0 <= n && forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == old(seq(dst)) && len(res)+n <= cap(res)
// @ ensures n > cap(dst)-len(dst) ==> forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i]) && dst[i] == 0
// @ decreases
func grow(dst []byte, n int) (res []byte) {
	if n <= cap(dst)-len(dst) {
		return dst
	}
	res = make([]byte, len(dst), 2*len(dst)+n)
	copy(res, dst /*@, perm(1/2) @*/)
	zero(dst)
	return res
}

// FromBytes takes ownership of b: the bytes are copied into the secret and b
// is zeroised.
//
// @ requires forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i])
// @ ensures forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i]) && b[i] == 0
// @ ensures res.Mem() && res.View() == old(seq(b))
// @ decreases
func FromBytes(b []byte) (res Secret) {
	data := make([]byte, len(b))
	copy(data, b /*@, perm(1/2) @*/)
	zero(b)
	res = Secret{b: &box{data: data}}
	// @ fold res.Mem()
	return res
}

// @ requires acc(s.Mem(), 1/64)
// @ ensures acc(s.Mem(), 1/64) && res === s.data() && len(res) == len(s.View())
// @ decreases
func (s Secret) bytes() (res []byte) {
	// @ unfold acc(s.Mem(), 1/64)
	if s.b == nil || s.b.destroyed {
		// @ fold acc(s.Mem(), 1/64)
		return nil
	}
	res = s.b.data
	// @ fold acc(s.Mem(), 1/64)
	return res
}

// Empty constructs a zero-length secret.
//
// @ ensures res.Mem() && res.View() == seq[byte]{}
// @ decreases
func Empty() (res Secret) {
	res = Secret{}
	// @ fold res.Mem()
	return res
}

// Len is the length in bytes.
//
// @ requires acc(s.Mem(), 1/32)
// @ ensures acc(s.Mem(), 1/32) && res == len(s.View())
// @ decreases
func (s Secret) Len() (res int) { return len(s.bytes()) }

// Empty reports whether the secret holds no bytes.
//
// @ requires acc(s.Mem(), 1/32)
// @ ensures acc(s.Mem(), 1/32) && res == (len(s.View()) == 0)
// @ decreases
func (s Secret) Empty() (res bool) { return len(s.bytes()) == 0 }

// Destroy zeroises the backing buffer. It is safe to call more than once.
//
// @ requires s.Mem()
// @ ensures s.Mem() && s.View() == seq[byte]{}
// @ decreases
func (s Secret) Destroy() {
	// @ unfold s.Mem()
	if s.b == nil {
		// @ fold s.Mem()
		return
	}
	// @ ghost previous := s.b.data
	zero(s.b.data)
	// @ assert forall i int :: { &previous[i] } 0 <= i && i < len(previous) ==> previous[i] == 0
	s.b.data = nil
	s.b.destroyed = true
	// @ fold s.Mem()
}

// Equal compares in constant time with respect to the contents.
//
// @ requires acc(s.Mem(), 1/16) && acc(o.Mem(), 1/16)
// @ ensures acc(s.Mem(), 1/16) && acc(o.Mem(), 1/16)
// @ ensures res == (s.View() == o.View())
// @ decreases
func (s Secret) Equal(o Secret) (res bool) {
	sb := s.bytes()
	ob := o.bytes()
	// @ unfold acc(s.Mem(), 1/16)
	// @ unfold acc(o.Mem(), 1/16)
	res = subtle.ConstantTimeCompare(sb, ob) == 1
	// @ fold acc(s.Mem(), 1/16)
	// @ fold acc(o.Mem(), 1/16)
	return res
}

// String returns the redacted display value.
//
// @ ensures res == Redacted
// @ decreases
func (Secret) String() (res string) { return Redacted }

// GoString returns a redacted Go representation.
//
// @ ensures res == "secret.Secret{" + Redacted + "}"
// @ decreases
func (Secret) GoString() (res string) { return "secret.Secret{" + Redacted + "}" }

// Format writes the redacted display value.
//
// @ requires f != nil
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Redacted)) }

// MarshalJSON encodes the redacted display value as JSON.
//
// @ ensures err == nil
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == strSeq(`"` + Redacted + `"`)
// @ decreases
func (Secret) MarshalJSON() (res []byte, err error) { return []byte(`"` + Redacted + `"`), nil }

// MarshalText encodes the redacted display value as text.
//
// @ ensures err == nil
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == strSeq(Redacted)
// @ decreases
func (Secret) MarshalText() (res []byte, err error) { return []byte(Redacted), nil }

// LogValue returns the redacted structured log value.
//
// @ ensures res == slog.StringValue(Redacted)
// @ decreases
func (Secret) LogValue() (res slog.Value) { return slog.StringValue(Redacted) }

// MarshalBinary refuses binary serialization.
//
// @ ensures res == nil && err != nil
// @ decreases
func (Secret) MarshalBinary() (res []byte, err error) {
	return nil, errors.New("secret: binary marshalling refused")
}

// UnmarshalText refuses text deserialization.
//
// @ ensures err != nil
// @ decreases
func (*Secret) UnmarshalText([]byte) (err error) {
	return errors.New("secret: text unmarshalling refused")
}

// UnmarshalBinary refuses binary deserialization.
//
// @ ensures err != nil
// @ decreases
func (*Secret) UnmarshalBinary([]byte) (err error) {
	return errors.New("secret: binary unmarshalling refused")
}

// GobDecode refuses gob deserialization.
//
// @ ensures err != nil
// @ decreases
func (*Secret) GobDecode([]byte) (err error) { return errors.New("secret: gob refused") }

// GobEncode refuses gob serialization.
//
// @ ensures res == nil && err != nil
// @ decreases
func (Secret) GobEncode() (res []byte, err error) { return nil, errors.New("secret: gob refused") }

// appendRaw is deliberately not appendTo: a raw Secret is not a Part.
//
// @ requires acc(s.Mem(), 1/32)
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures acc(s.Mem(), 1/32)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == old(seq(dst)) ++ s.View()
// @ decreases
func (s Secret) appendRaw(dst []byte) (res []byte) {
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/32)
	res = append( /*@ perm(1/64), @*/ grow(dst, len(b)), b...)
	// @ fold acc(s.Mem(), 1/32)
	return res
}

// @ ensures res == s.Inner()
// @ decreases
// @ pure
func (s Secret) secret() (res Secret) { return s }

// @ requires acc(s.Mem(), 1/32)
// @ ensures acc(s.Mem(), 1/32)
// @ ensures -1 <= res && res < len(s.View())
// @ ensures res == -1 ==> forall j int :: { s.View()[j] } 0 <= j && j < len(s.View()) ==> s.View()[j] != c
// @ ensures res >= 0 ==> s.View()[res] == c && forall j int :: { s.View()[j] } 0 <= j && j < res ==> s.View()[j] != c
// @ decreases
func (s Secret) indexByte(c byte) (res int) {
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/32)
	res = indexByte(b, c /*@, 1/64 @*/)
	// @ fold acc(s.Mem(), 1/32)
	return res
}

// @ requires p > 0 && forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], p)
// @ ensures forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], p)
// @ ensures -1 <= res && res < len(b)
// @ ensures res == -1 ==> forall j int :: { b[j] } 0 <= j && j < len(b) ==> b[j] != c
// @ ensures res >= 0 ==> b[res] == c && forall j int :: { b[j] } 0 <= j && j < res ==> b[j] != c
// @ decreases
func indexByte(b []byte, c byte /*@, ghost p perm @*/) (res int) {
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], p)
	// @ invariant len(b) > 0 ==> 0 <= i0 && i0 <= len(b)
	// @ invariant len(b) > 0 ==> forall j int :: { b[j] } 0 <= j && j < i0 ==> b[j] != c
	// @ decreases len(b) - i0
	for i, v := range b /*@ with i0 @*/ {
		if v == c {
			return i
		}
	}
	return -1
}

// Part is a fragment of a rendered secret file or payload. Only literals and
// validated secret types implement it, so an unvalidated KeePass value cannot
// be interpolated into an environment file.
type Part interface {
	// @ ghost
	// @ decreases
	// @ pure IsLit() bool

	// @ ghost
	// @ decreases
	// @ pure Text() string

	// @ ghost
	// @ decreases
	// @ pure Inner() Secret

	// @ requires !IsLit() ==> acc(Inner().Mem(), 1/32)
	// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
	// @ ensures !IsLit() ==> acc(Inner().Mem(), 1/32)
	// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
	// @ ensures seq(res) == old(seq(dst)) ++ (IsLit() ? strSeq(Text()) : Inner().View())
	// @ decreases
	appendTo(dst []byte) (res []byte)
}

// Lit is a non-secret literal fragment.
type Lit string

/*@
ghost
ensures res
decreases
pure func (l Lit) IsLit() (res bool) { return true }

ghost
ensures res == string(l)
decreases
pure func (l Lit) Text() (res string) { return string(l) }

ghost
decreases
pure func (l Lit) Inner() Secret { return Secret{} }
@*/

// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == old(seq(dst)) ++ strSeq(string(l))
// @ decreases
func (l Lit) appendTo(dst []byte) (res []byte) {
	return append( /*@ perm(1/2), @*/ grow(dst, len(l)), []byte(string(l))...)
}

/*@
ghost
decreases
pure func PartItem(p Part) seq[Secret] {
	return p == nil || p.IsLit() ? seq[Secret]{} : seq[Secret]{ p.Inner() }
}

ghost
decreases len(ps)
pure func PartSecrets(ps seq[Part]) seq[Secret] {
	return len(ps) == 0 ? seq[Secret]{} :
		len(ps) == 1 ? PartItem(ps[0]) :
		len(ps) == 2 ? PartItem(ps[0]) ++ PartItem(ps[1]) :
		len(ps) == 3 ? PartItem(ps[0]) ++ PartItem(ps[1]) ++ PartItem(ps[2]) :
		len(ps) == 4 ? PartItem(ps[0]) ++ PartItem(ps[1]) ++ PartItem(ps[2]) ++ PartItem(ps[3]) :
		len(ps) == 5 ? PartItem(ps[0]) ++ PartItem(ps[1]) ++ PartItem(ps[2]) ++ PartItem(ps[3]) ++ PartItem(ps[4]) :
		PartSecrets(ps[:len(ps)-1]) ++ PartItem(ps[len(ps)-1])
}

ghost
ensures forall i int :: { ps[i] } 0 <= i && i < len(ps) && ps[i] != nil && !ps[i].IsLit() ==> ps[i].Inner() elem PartSecrets(ps)
decreases len(ps)
func PartSecretsCover(ps seq[Part]) {
	if len(ps) > 5 {
		PartSecretsCover(ps[:len(ps)-1])
		assert forall i int :: { ps[:len(ps)-1][i] } 0 <= i && i < len(ps)-1 ==> ps[:len(ps)-1][i] === ps[i]
	}
}

ghost
requires forall i int :: { ps[i] } 0 <= i && i < len(ps) && ps[i] != nil && !ps[i].IsLit() ==> ps[i].Inner() elem all
ensures forall s Secret :: { s elem PartSecrets(ps) } s elem PartSecrets(ps) ==> s elem all
decreases len(ps)
func PartSecretsSubset(ps seq[Part], all seq[Secret]) {
	if len(ps) > 0 {
		PartSecretsSubset(ps[:len(ps)-1], all)
		assert forall i int :: { ps[i] } 0 <= i && i < len(ps) ==> ps[i] != nil && !ps[i].IsLit() ==> PartItem(ps[i]) == seq[Secret]{ ps[i].Inner() }
		assert PartSecrets(ps) == PartSecrets(ps[:len(ps)-1]) ++ PartItem(ps[len(ps)-1])
	}
	assert forall s Secret :: { s elem PartSecrets(ps) } s elem PartSecrets(ps) ==> s elem all
}

ghost
requires forall i int :: { ps[i] } 0 <= i && i < len(ps) && ps[i] != nil && !ps[i].IsLit() ==> ps[i].Inner() elem all
requires forall s Secret :: { s elem all } s elem all ==> acc(s.Mem(), _)
decreases len(ps)
pure func partsView(ps seq[Part], all seq[Secret]) seq[byte] {
	return len(ps) == 0 ? seq[byte]{} :
		(ps[len(ps)-1] == nil ? partsView(ps[:len(ps)-1], all) :
		(ps[len(ps)-1].IsLit() ? partsView(ps[:len(ps)-1], all) ++ strSeq(ps[len(ps)-1].Text()) :
			partsView(ps[:len(ps)-1], all) ++ ps[len(ps)-1].Inner().View()))
}
@*/

// Join renders parts into one new secret.
//
// @ requires forall i int :: { &parts[i] } 0 <= i && i < len(parts) ==> acc(&parts[i], 1/2) && parts[i] != nil
// @ requires forall s Secret :: { s elem PartSecrets(seq(parts)) } s elem PartSecrets(seq(parts)) ==> acc(s.Mem(), 1/16)
// @ ensures forall i int :: { &parts[i] } 0 <= i && i < len(parts) ==> acc(&parts[i], 1/2)
// @ ensures forall s Secret :: { s elem PartSecrets(seq(parts)) } s elem PartSecrets(seq(parts)) ==> acc(s.Mem(), 1/16)
// @ ensures forall i int :: { parts[i] } 0 <= i && i < len(parts) && parts[i] != nil && !parts[i].IsLit() ==> parts[i].Inner() elem PartSecrets(seq(parts))
// @ ensures res.Mem() && res.View() == partsView(seq(parts), PartSecrets(seq(parts)))
// @ decreases
func Join(parts ...Part) (res Secret) {
	// @ ghost parts0 := seq(parts)
	// @ PartSecretsCover(parts0)
	// @ ghost all := PartSecrets(parts0)
	var out []byte
	// @ invariant 0 <= i && i <= len(parts)
	// @ invariant forall j int :: { &parts[j] } 0 <= j && j < len(parts) ==> acc(&parts[j], 1/2) && parts[j] != nil
	// @ invariant seq(parts) == parts0
	// @ invariant forall j int :: { parts0[j] } 0 <= j && j < len(parts0) && parts0[j] != nil && !parts0[j].IsLit() ==> parts0[j].Inner() elem all
	// @ invariant forall s Secret :: { s elem all } s elem all ==> acc(s.Mem(), 1/16)
	// @ invariant forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
	// @ invariant seq(out) == partsView(parts0[:i], all)
	// @ decreases len(parts) - i
	for i := 0; i < len(parts); i++ {
		p := parts[i]
		// @ ghost prev := seq(out)
		out = p.appendTo(out)
		// @ ghost nxt := parts0[:i+1]
		// @ assert len(nxt) == i+1 && nxt[i] === p && nxt[:i] == parts0[:i]
		// @ assert p.IsLit() ==> partsView(nxt, all) == prev ++ strSeq(p.Text())
		// @ assert !p.IsLit() ==> partsView(nxt, all) == prev ++ p.Inner().View()
	}
	// @ assert parts0[:len(parts)] == parts0
	// @ assert forall j int :: { parts[j] } 0 <= j && j < len(parts) ==> parts[j] === parts0[j]
	return FromBytes(out)
}

// Holder is implemented by every type that wraps a Secret; it lets generic
// sinks accept validated newtypes without exposing their bytes.
type Holder interface {
	// @ ghost
	// @ decreases
	// @ pure Inner() Secret

	// @ ensures res == Inner()
	// @ decreases
	// @ pure
	secret() (res Secret)
}

/*@
ghost
decreases
pure func HolderItem(h Holder) seq[Secret] {
	return h == nil ? seq[Secret]{} : seq[Secret]{ h.Inner() }
}

ghost
decreases len(hs)
pure func HolderSecrets(hs seq[Holder]) seq[Secret] {
	return len(hs) == 0 ? seq[Secret]{} :
		len(hs) == 1 ? HolderItem(hs[0]) :
		len(hs) == 2 ? HolderItem(hs[0]) ++ HolderItem(hs[1]) :
		HolderSecrets(hs[:len(hs)-1]) ++ HolderItem(hs[len(hs)-1])
}

ghost
ensures forall i int :: { hs[i] } 0 <= i && i < len(hs) && hs[i] != nil ==> hs[i].Inner() elem HolderSecrets(hs)
decreases len(hs)
func HolderSecretsCover(hs seq[Holder]) {
	if len(hs) > 2 {
		HolderSecretsCover(hs[:len(hs)-1])
		assert forall i int :: { hs[:len(hs)-1][i] } 0 <= i && i < len(hs)-1 ==> hs[:len(hs)-1][i] === hs[i]
	}
}

ghost
requires forall s Secret :: { s elem HolderSecrets(xs) } s elem HolderSecrets(xs) ==> s.Mem()
requires h != nil && h.Inner().Mem()
ensures forall s Secret :: { s elem HolderSecrets(xs ++ seq[Holder]{ h }) } s elem HolderSecrets(xs ++ seq[Holder]{ h }) ==> s.Mem()
ensures h.Inner() elem HolderSecrets(xs ++ seq[Holder]{ h })
ensures forall s Secret :: { s elem HolderSecrets(xs) } s elem HolderSecrets(xs) ==> s elem HolderSecrets(xs ++ seq[Holder]{ h })
decreases
func ExtendHolderSecrets(xs seq[Holder], h Holder) {
	if h.Inner() elem HolderSecrets(xs) {
		unfold h.Inner().Mem()
		if h.Inner().b != nil {
			unfold acc(h.Inner().Mem(), 1/16)
		}
		fold h.Inner().Mem()
	}
	ys := xs ++ seq[Holder]{ h }
	assert len(ys) == len(xs) + 1 && ys[len(xs)] === h
	assert forall j int :: { ys[:len(xs)][j] } 0 <= j && j < len(xs) ==> ys[:len(xs)][j] === xs[j]
	assert ys[:len(xs)] == xs
	if len(xs) == 0 {
		assert HolderSecrets(ys) == HolderItem(h)
	} else if len(xs) == 1 {
		assert HolderSecrets(ys) == HolderItem(xs[0]) ++ HolderItem(h)
	} else {
		assert HolderSecrets(ys) == HolderSecrets(xs) ++ HolderItem(h)
	}
}
@*/

// DestroyAll destroys every holder; nil-safe for zero values.
//
// @ requires forall i int :: { &hs[i] } 0 <= i && i < len(hs) ==> acc(&hs[i], 1/2)
// @ requires forall s Secret :: { s elem HolderSecrets(seq(hs)) } s elem HolderSecrets(seq(hs)) ==> s.Mem()
// @ ensures forall i int :: { &hs[i] } 0 <= i && i < len(hs) ==> acc(&hs[i], 1/2)
// @ ensures forall s Secret :: { s elem HolderSecrets(seq(hs)) } s elem HolderSecrets(seq(hs)) ==> s.Mem()
// @ ensures forall i int :: { hs[i] } 0 <= i && i < len(hs) && hs[i] != nil ==> hs[i].Inner() elem HolderSecrets(seq(hs)) && hs[i].Inner().View() == seq[byte]{}
// @ decreases
func DestroyAll(hs ...Holder) {
	// @ HolderSecretsCover(seq(hs))
	// @ ghost all := HolderSecrets(seq(hs))
	// @ invariant 0 <= i && i <= len(hs)
	// @ invariant forall j int :: { &hs[j] } 0 <= j && j < len(hs) ==> acc(&hs[j], 1/2)
	// @ invariant all == HolderSecrets(seq(hs))
	// @ invariant forall j int :: { hs[j] } 0 <= j && j < len(hs) && hs[j] != nil ==> hs[j].Inner() elem all
	// @ invariant forall s Secret :: { s elem all } s elem all ==> s.Mem()
	// @ invariant forall j int :: { hs[j] } 0 <= j && j < i && hs[j] != nil ==> hs[j].Inner().View() == seq[byte]{}
	// @ decreases len(hs) - i
	for i := 0; i < len(hs); i++ {
		h := hs[i]
		if h != nil {
			h.secret().Destroy()
		}
	}
}

// TrimTrailingNewlines drops every trailing "\n", as shell command
// substitution does for keepassxc-cli output. The result shares no buffer
// with s, which is destroyed.
//
// @ requires s.Mem()
// @ ensures s.Mem() && s.View() == seq[byte]{}
// @ ensures res.Mem()
// @ ensures len(res.View()) <= len(old(s.View())) && res.View() == old(s.View())[:len(res.View())]
// @ ensures len(res.View()) > 0 ==> res.View()[len(res.View())-1] != '\n'
// @ decreases
func TrimTrailingNewlines(s Secret) (res Secret) {
	b := s.bytes()
	end := len(b)
	// @ unfold s.Mem()
	// @ invariant 0 <= end && end <= len(b)
	// @ invariant s.b != nil ==> acc(s.b, 1/2)
	// @ invariant b === (s.b == nil ? []byte(nil) : s.b.data)
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], 1/2)
	// @ decreases end
	for end > 0 && b[end-1] == '\n' {
		end--
	}
	out := FromBytes(b[:end])
	// @ fold s.Mem()
	s.Destroy()
	return out
}
