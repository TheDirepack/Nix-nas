// +gobra

package secret

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// FormatError reports a KeePass value with an unsafe or unexpected format.
// The label is non-secret; the value never appears in the message.
type FormatError struct{ Label string }

/*@
pred (e *FormatError) ErrorMem() { acc(e, _) }

ghost
requires acc(e.ErrorMem(), _)
decreases
pure func (e *FormatError) IsDuplicableMem() bool { return true }

ghost
preserves e.ErrorMem()
ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
ensures e.IsDuplicableMem() ==> e.ErrorMem()
decreases
func (e *FormatError) Duplicate() {
	unfold e.ErrorMem()
	fold acc(e.ErrorMem(), 2/1)
}

*FormatError implements error
@*/

// Error describes the invalid secret format.
//
// @ preserves e.ErrorMem()
// @ ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
// @ decreases
func (e *FormatError) Error() string {
	return /*@ unfolding e.ErrorMem() in @*/ e.Label + " has an unsafe or unexpected format in KeePassXC."
}

/*@
ghost
decreases
pure func hexSpec(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

ghost
decreases
pure func alnumSpec(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

ghost
decreases
pure func atomSpec(c byte) bool {
	return c == '.' || c == '_' || c == '~' || c == '+' || c == '/' || c == '=' || c == ':' || c == '@' || c == '-' || alnumSpec(c)
}

ghost
decreases
pure func tokenSpec(c byte) bool {
	return c == '.' || c == '_' || c == '~' || c == '-' || alnumSpec(c)
}

ghost
decreases
pure func topicSpec(c byte) bool {
	return c == '_' || c == '-' || alnumSpec(c)
}

ghost
decreases
pure func classify(kind int, c byte) bool {
	return kind == 0 ? hexSpec(c) : (kind == 1 ? atomSpec(c) : (kind == 2 ? tokenSpec(c) : topicSpec(c)))
}

ghost
ensures forall c byte :: { hexSpec(c) } hexSpec(c) ==> atomSpec(c)
decreases
func hexIsAtom() {}

ghost
ensures res == classify(kind, c)
decreases
func bytePred(ghost kind int, c byte) (res bool)
@*/

// @ ensures res == hexSpec(c)
// @ decreases
// @ pure
func isHex(c byte) (res bool) {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

// @ ensures res == alnumSpec(c)
// @ decreases
// @ pure
func isAlnum(c byte) (res bool) {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// atomByte is the environment-file-safe alphabet [A-Za-z0-9._~+/=:@-].
//
// @ ensures res == atomSpec(c)
// @ decreases
func atomByte(c byte) (res bool) {
	switch c {
	case '.', '_', '~', '+', '/', '=', ':', '@', '-':
		return true
	}
	return isAlnum(c)
}

// tokenByte is the Authentik token alphabet [A-Za-z0-9._~-].
//
// @ ensures res == tokenSpec(c)
// @ decreases
func tokenByte(c byte) (res bool) {
	switch c {
	case '.', '_', '~', '-':
		return true
	}
	return isAlnum(c)
}

// topicByte is the ntfy topic alphabet [A-Za-z0-9_-].
//
// @ ensures res == topicSpec(c)
// @ decreases
// @ pure
func topicByte(c byte) (res bool) { return c == '_' || c == '-' || isAlnum(c) }

// @ requires ok implements bytePred{kind}
// @ requires forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/64)
// @ ensures forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/64)
// @ ensures res == forall i int :: { b[i] } 0 <= i && i < len(b) ==> classify(kind, b[i])
// @ decreases
func all(b []byte, ok func(byte) bool /*@, ghost kind int @*/) (res bool) {
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], 1/64)
	// @ invariant len(b) > 0 ==> 0 <= i0 && i0 <= len(b)
	// @ invariant len(b) > 0 ==> forall j int :: { b[j] } 0 <= j && j < i0 ==> classify(kind, b[j])
	// @ decreases len(b) - i0
	for _, c := range b /*@ with i0 @*/ {
		if !(ok(c) /*@ as bytePred{kind} @*/) {
			return false
		}
	}
	return true
}

// HexKey is a secret of exactly a configured number of hex digits.
type HexKey struct{ s Secret }

// NewHexKey validates s as exactly digits hex characters.
//
// @ requires acc(s.Mem(), 1/16)
// @ ensures acc(s.Mem(), 1/16)
// @ ensures err == nil ==> res.Inner() == s && len(s.View()) == digits
// @ ensures err == nil ==> forall i int :: { s.View()[i] } 0 <= i && i < len(s.View()) ==> hexSpec(s.View()[i])
// @ ensures err != nil ==> res.Inner() == Secret{}
// @ decreases
func NewHexKey(s Secret, digits int, label string) (res HexKey, err error) {
	// @ proof isHex implements bytePred{0} {
	// @ 	res = isHex(c)
	// @ }
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/16)
	if len(b) != digits || !all(b, isHex /*@, 0 @*/) {
		// @ fold acc(s.Mem(), 1/16)
		return HexKey{}, &FormatError{Label: label}
	}
	// @ fold acc(s.Mem(), 1/16)
	return HexKey{s: s}, nil
}

// RandomHex returns n random bytes hex-encoded, like `openssl rand -hex n`.
//
// @ requires 0 <= n
// @ ensures err == nil ==> res.Inner().Mem() && len(res.Inner().View()) == 2*n
// @ ensures err == nil ==> forall i int :: { res.Inner().View()[i] } 0 <= i && i < 2*n ==> hexSpec(res.Inner().View()[i])
// @ decreases
func RandomHex(n int) (res HexKey, err error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return HexKey{}, fmt.Errorf("secret: random source: %w", err)
	}
	out := make([]byte, hex.EncodedLen(n))
	hex.Encode(out, raw)
	zero(raw)
	return HexKey{s: FromBytes(out)}, nil
}

/*@
ghost
decreases
pure func (k HexKey) Inner() Secret { return k.s }

ghost
ensures !res
decreases
pure func (k HexKey) IsLit() (res bool) { return false }

ghost
decreases
pure func (k HexKey) Text() string { return "" }
@*/

// @ requires acc(k.Inner().Mem(), 1/32)
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures acc(k.Inner().Mem(), 1/32)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == old(seq(dst)) ++ k.Inner().View()
// @ decreases
func (k HexKey) appendTo(dst []byte) (res []byte) { return k.s.appendRaw(dst) }

// @ ensures res == k.Inner()
// @ decreases
// @ pure
func (k HexKey) secret() (res Secret) { return k.s }

// Secret returns the underlying opaque secret.
//
// @ ensures res == k.Inner()
// @ decreases
func (k HexKey) Secret() (res Secret) { return k.s }

// Atom is a secret restricted to the environment-file-safe alphabet.
type Atom struct{ s Secret }

// NewAtom validates length bounds and the atom alphabet.
//
// @ requires acc(s.Mem(), 1/16)
// @ ensures acc(s.Mem(), 1/16)
// @ ensures err == nil ==> res.Inner() == s && minimum <= len(s.View()) && len(s.View()) <= maximum && len(s.View()) > 0
// @ ensures err == nil ==> forall i int :: { s.View()[i] } 0 <= i && i < len(s.View()) ==> atomSpec(s.View()[i])
// @ decreases
func NewAtom(s Secret, label string, minimum, maximum int) (res Atom, err error) {
	// @ proof atomByte implements bytePred{1} {
	// @ 	res = atomByte(c)
	// @ }
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/16)
	if len(b) < minimum || len(b) > maximum || len(b) == 0 || !all(b, atomByte /*@, 1 @*/) {
		// @ fold acc(s.Mem(), 1/16)
		return Atom{}, &FormatError{Label: label}
	}
	// @ fold acc(s.Mem(), 1/16)
	return Atom{s: s}, nil
}

/*@
ghost
decreases
pure func (a Atom) Inner() Secret { return a.s }

ghost
ensures !res
decreases
pure func (a Atom) IsLit() (res bool) { return false }

ghost
decreases
pure func (a Atom) Text() string { return "" }
@*/

// @ requires acc(a.Inner().Mem(), 1/32)
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures acc(a.Inner().Mem(), 1/32)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == old(seq(dst)) ++ a.Inner().View()
// @ decreases
func (a Atom) appendTo(dst []byte) (res []byte) { return a.s.appendRaw(dst) }

// @ ensures res == a.Inner()
// @ decreases
// @ pure
func (a Atom) secret() (res Secret) { return a.s }

// Secret returns the underlying opaque secret.
//
// @ ensures res == a.Inner()
// @ decreases
func (a Atom) Secret() (res Secret) { return a.s }

// AtomFromHex widens a validated hex key; hex is a subset of the atom alphabet.
//
// @ ensures res.Inner() == k.Inner()
// @ ensures forall c byte :: { hexSpec(c) } hexSpec(c) ==> atomSpec(c)
// @ decreases
func AtomFromHex(k HexKey) (res Atom) {
	// @ hexIsAtom()
	return Atom(k)
}

// APIToken is an Authentik API or outpost token: [A-Za-z0-9._~-]{20,4096}.
type APIToken struct{ s Secret }

// TokenFormatError is the operator-facing token rejection.
type TokenFormatError struct{ Label string }

/*@
pred (e *TokenFormatError) ErrorMem() { acc(e, _) }

ghost
requires acc(e.ErrorMem(), _)
decreases
pure func (e *TokenFormatError) IsDuplicableMem() bool { return true }

ghost
preserves e.ErrorMem()
ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
ensures e.IsDuplicableMem() ==> e.ErrorMem()
decreases
func (e *TokenFormatError) Duplicate() {
	unfold e.ErrorMem()
	fold acc(e.ErrorMem(), 2/1)
}

*TokenFormatError implements error
@*/

// Error describes the invalid secret format.
//
// @ preserves e.ErrorMem()
// @ ensures e.IsDuplicableMem() == old(e.IsDuplicableMem())
// @ decreases
func (e *TokenFormatError) Error() string {
	return /*@ unfolding e.ErrorMem() in @*/ e.Label + " format is invalid."
}

// NewAPIToken validates the Authentik token alphabet and length.
//
// @ requires acc(s.Mem(), 1/16)
// @ ensures acc(s.Mem(), 1/16)
// @ ensures err == nil ==> res.Inner() == s && 20 <= len(s.View()) && len(s.View()) <= 4096
// @ ensures err == nil ==> forall i int :: { s.View()[i] } 0 <= i && i < len(s.View()) ==> tokenSpec(s.View()[i])
// @ decreases
func NewAPIToken(s Secret, label string) (res APIToken, err error) {
	// @ proof tokenByte implements bytePred{2} {
	// @ 	res = tokenByte(c)
	// @ }
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/16)
	if len(b) < 20 || len(b) > 4096 || !all(b, tokenByte /*@, 2 @*/) {
		// @ fold acc(s.Mem(), 1/16)
		return APIToken{}, &TokenFormatError{Label: label}
	}
	// @ fold acc(s.Mem(), 1/16)
	return APIToken{s: s}, nil
}

/*@
ghost
decreases
pure func (t APIToken) Inner() Secret { return t.s }

ghost
ensures !res
decreases
pure func (t APIToken) IsLit() (res bool) { return false }

ghost
decreases
pure func (t APIToken) Text() string { return "" }
@*/

// @ requires acc(t.Inner().Mem(), 1/32)
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures acc(t.Inner().Mem(), 1/32)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == old(seq(dst)) ++ t.Inner().View()
// @ decreases
func (t APIToken) appendTo(dst []byte) (res []byte) { return t.s.appendRaw(dst) }

// @ ensures res == t.Inner()
// @ decreases
// @ pure
func (t APIToken) secret() (res Secret) { return t.s }

// Secret returns the underlying opaque secret.
//
// @ ensures res == t.Inner()
// @ decreases
func (t APIToken) Secret() (res Secret) { return t.s }

// NtfyTopic is the private alert topic: [A-Za-z0-9_-]{8,128}.
type NtfyTopic struct{ s Secret }

// NewNtfyTopic validates the topic alphabet, which also keeps it out of URL
// path traversal and curl config injection.
//
// @ requires acc(s.Mem(), 1/16)
// @ ensures acc(s.Mem(), 1/16)
// @ ensures err == nil ==> res.Inner() == s && 8 <= len(s.View()) && len(s.View()) <= 128
// @ ensures err == nil ==> forall i int :: { s.View()[i] } 0 <= i && i < len(s.View()) ==> topicSpec(s.View()[i])
// @ decreases
func NewNtfyTopic(s Secret) (res NtfyTopic, err error) {
	// @ proof topicByte implements bytePred{3} {
	// @ 	res = topicByte(c)
	// @ }
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/16)
	if len(b) < 8 || len(b) > 128 || !all(b, topicByte /*@, 3 @*/) {
		// @ fold acc(s.Mem(), 1/16)
		return NtfyTopic{}, &FormatError{Label: "ntfy alert topic"}
	}
	// @ fold acc(s.Mem(), 1/16)
	return NtfyTopic{s: s}, nil
}

/*@
ghost
decreases
pure func (t NtfyTopic) Inner() Secret { return t.s }

ghost
ensures !res
decreases
pure func (t NtfyTopic) IsLit() (res bool) { return false }

ghost
decreases
pure func (t NtfyTopic) Text() string { return "" }
@*/

// @ requires acc(t.Inner().Mem(), 1/32)
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures acc(t.Inner().Mem(), 1/32)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == old(seq(dst)) ++ t.Inner().View()
// @ decreases
func (t NtfyTopic) appendTo(dst []byte) (res []byte) { return t.s.appendRaw(dst) }

// @ ensures res == t.Inner()
// @ decreases
// @ pure
func (t NtfyTopic) secret() (res Secret) { return t.s }

// Secret returns the underlying opaque secret.
//
// @ ensures res == t.Inner()
// @ decreases
func (t NtfyTopic) Secret() (res Secret) { return t.s }

// Opaque wraps a KeePass value that is staged verbatim into a file and never
// interpolated, so it needs no alphabet; it must be nonempty.
type Opaque struct{ s Secret }

// NewOpaque rejects only an empty value.
//
// @ requires acc(s.Mem(), 1/16)
// @ ensures acc(s.Mem(), 1/16)
// @ ensures err == nil ==> res.Inner() == s && len(s.View()) > 0
// @ decreases
func NewOpaque(s Secret, label string) (res Opaque, err error) {
	if s.Empty() {
		return Opaque{}, &FormatError{Label: label}
	}
	return Opaque{s: s}, nil
}

/*@
ghost
decreases
pure func (o Opaque) Inner() Secret { return o.s }
@*/

// @ ensures res == o.Inner()
// @ decreases
// @ pure
func (o Opaque) secret() (res Secret) { return o.s }
