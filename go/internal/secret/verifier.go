// +gobra

// @ dup pkgInvariant errInvalidJSONString != nil

package secret

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

// VerifierAlgorithm names the only accepted journal password verifier.
const VerifierAlgorithm = "scrypt-n32768-r8-p1"

// AccountPassword binds a non-secret username to its secret password.
type AccountPassword struct {
	Username string
	Password Secret
}

// Verifier is the non-secret journal record. It is safe to persist: the
// digest is memory-hard and salted per journal.
type Verifier struct {
	Algorithm string `json:"algorithm"`
	Salt      string `json:"salt"`
	Digest    string `json:"digest"`
}

/*@
ghost
decreases len(xs)
pure func AccountSecrets(xs seq[AccountPassword]) seq[Secret] {
	return len(xs) == 0 ? seq[Secret]{} : AccountSecrets(xs[:len(xs)-1]) ++ seq[Secret]{ xs[len(xs)-1].Password }
}

ghost
ensures forall i int :: { xs[i] } 0 <= i && i < len(xs) ==> xs[i].Password elem AccountSecrets(xs)
decreases len(xs)
func AccountSecretsCover(xs seq[AccountPassword]) {
	if len(xs) > 0 {
		AccountSecretsCover(xs[:len(xs)-1])
		assert forall i int :: { xs[:len(xs)-1][i] } 0 <= i && i < len(xs)-1 ==> xs[:len(xs)-1][i] == xs[i]
	}
}

ghost
requires forall s Secret :: { s elem AccountSecrets(xs) } s elem AccountSecrets(xs) ==> s.Mem()
requires a.Password.Mem() && len(a.Password.View()) > 0
ensures forall s Secret :: { s elem AccountSecrets(xs ++ seq[AccountPassword]{ a }) } s elem AccountSecrets(xs ++ seq[AccountPassword]{ a }) ==> s.Mem()
decreases
func ExtendAccountSecrets(xs seq[AccountPassword], a AccountPassword) {
	if a.Password elem AccountSecrets(xs) {
		unfold a.Password.Mem()
		unfold acc(a.Password.Mem(), 1/16)
	}
	ys := xs ++ seq[AccountPassword]{ a }
	assert len(ys) == len(xs) + 1 && ys[len(xs)] == a
	assert forall j int :: { ys[:len(xs)][j] } 0 <= j && j < len(xs) ==> ys[:len(xs)][j] == xs[j]
	assert ys[:len(xs)] == xs
	assert AccountSecrets(ys) == AccountSecrets(xs) ++ seq[Secret]{ a.Password }
}
@*/

// @ trusted
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/64)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/64)
// @ ensures seq(accounts) == old(seq(accounts))
// @ ensures len(out) == len(accounts)
// @ ensures forall i int :: { &out[i] } 0 <= i && i < len(out) ==> acc(&out[i])
// @ ensures forall i int :: { &out[i] } 0 <= i && i < len(out) ==> out[i] elem seq(accounts)
// @ ensures forall i int :: { &out[i] } 0 <= i && i < len(out) ==> out[i].Password elem AccountSecrets(seq(accounts))
// @ decreases _
func sortedInputs(accounts []AccountPassword) (out []AccountPassword) {
	out = slices.Clone(accounts)
	// Python sorts (username, password) tuples; UTF-8 byte order equals code
	// point order.
	slices.SortFunc(out, func(a, b AccountPassword) int {
		if c := bytes.Compare([]byte(a.Username), []byte(b.Username)); c != 0 {
			return c
		}
		return bytes.Compare(a.Password.bytes(), b.Password.bytes())
	})
	return out
}

// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ decreases
func appendPythonJSONRune(dst []byte, r rune) (res []byte) {
	switch {
	case r == '"':
		return append( /*@ perm(1/2), @*/ dst, '\\', '"')
	case r == '\\':
		return append( /*@ perm(1/2), @*/ dst, '\\', '\\')
	case r == '\n':
		return append( /*@ perm(1/2), @*/ dst, '\\', 'n')
	case r == '\r':
		return append( /*@ perm(1/2), @*/ dst, '\\', 'r')
	case r == '\t':
		return append( /*@ perm(1/2), @*/ dst, '\\', 't')
	case r == '\b':
		return append( /*@ perm(1/2), @*/ dst, '\\', 'b')
	case r == '\f':
		return append( /*@ perm(1/2), @*/ dst, '\\', 'f')
	case r >= 0x20 && r <= 0x7e:
		return append( /*@ perm(1/2), @*/ dst, byte(r))
	case r > 0xffff:
		hi, lo := utf16.EncodeRune(r)
		return fmt.Appendf(dst, `\u%04x\u%04x`, hi, lo)
	default:
		return fmt.Appendf(dst, `\u%04x`, r)
	}
}

// appendPythonJSONString matches json.dumps(ensure_ascii=True).
//
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ requires forall i int :: { &s[i] } 0 <= i && i < len(s) ==> acc(&s[i], 1/64)
// @ ensures forall i int :: { &s[i] } 0 <= i && i < len(s) ==> acc(&s[i], 1/64)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ decreases
func appendPythonJSONString(dst, s []byte) (res []byte) {
	dst = append( /*@ perm(1/2), @*/ dst, '"')
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { &dst[j] } 0 <= j && j < len(dst) ==> acc(&dst[j])
	// @ invariant forall j int :: { &s[j] } 0 <= j && j < len(s) ==> acc(&s[j], 1/64)
	// @ decreases len(s) - i
	for i := 0; i < len(s); {
		// @ assert forall k int :: { &s[i:][k] } 0 <= k && k < len(s)-i ==> &s[i:][k] == &s[i+k]
		r, size := utf8.DecodeRune(s[i:])
		i += size
		dst = appendPythonJSONRune(dst, r)
	}
	return append( /*@ perm(1/2), @*/ dst, '"')
}

// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ requires acc(s.Mem(), 1/32)
// @ ensures acc(s.Mem(), 1/32)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ decreases
func appendPythonJSONSecret(dst []byte, s Secret) (res []byte) {
	pw := s.bytes()
	// @ unfold acc(s.Mem(), 1/32)
	res = appendPythonJSONString(dst, pw)
	// @ fold acc(s.Mem(), 1/32)
	return res
}

// verifierMaterial is json.dumps({"keepass": ..., "accounts": sorted(...)},
// sort_keys=True, separators=(",", ":")).
//
// @ requires acc(keepass.Mem(), 1/16)
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ requires forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ decreases
func verifierMaterial(keepass Secret, accounts []AccountPassword) (res []byte) {
	// @ AccountSecretsCover(seq(accounts))
	// @ ghost all := AccountSecrets(seq(accounts))
	out := []byte(`{"accounts":[`)
	sorted := sortedInputs(accounts)
	// @ assert AccountSecrets(seq(accounts)) == all
	// @ invariant forall j int :: { &sorted[j] } 0 <= j && j < len(sorted) ==> acc(&sorted[j])
	// @ invariant forall j int :: { &sorted[j] } 0 <= j && j < len(sorted) ==> sorted[j].Password elem all
	// @ invariant forall s Secret :: { s elem all } s elem all ==> acc(s.Mem(), 1/16)
	// @ invariant forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
	// @ decreases len(sorted) - i0
	for i, a := range sorted /*@ with i0 @*/ {
		if i > 0 {
			out = append( /*@ perm(1/2), @*/ out, ',')
		}
		out = append( /*@ perm(1/2), @*/ out, '[')
		out = appendPythonJSONString(out, []byte(a.Username))
		out = append( /*@ perm(1/2), @*/ out, ',')
		out = appendPythonJSONSecret(out, a.Password)
		out = append( /*@ perm(1/2), @*/ out, ']')
	}
	out = append( /*@ perm(1/2), @*/ out, []byte(`],"keepass":`)...)
	out = appendPythonJSONSecret(out, keepass)
	return append( /*@ perm(1/2), @*/ out, '}')
}

// @ requires acc(keepass.Mem(), 1/16)
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ requires forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures err == nil ==> len(res) == 64
// @ decreases
func verifierDigest(keepass Secret, accounts []AccountPassword, salt []byte) (res string, err error) {
	material := verifierMaterial(keepass, accounts)
	defer zero(material)
	key, err := scrypt.Key(material, salt, 1<<15, 8, 1, 32)
	if err != nil {
		return "", fmt.Errorf("secret: scrypt: %w", err)
	}
	return hex.EncodeToString(key), nil
}

// NewVerifier salts and derives a fresh journal verifier.
//
// @ requires acc(keepass.Inner().Mem(), 1/16)
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ requires forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Inner().Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures err == nil ==> res.Algorithm == VerifierAlgorithm && len(res.Salt) == 32 && len(res.Digest) == 64
// @ decreases
func NewVerifier(keepass KeePassPassword, accounts []AccountPassword) (res Verifier, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return Verifier{}, fmt.Errorf("secret: random source: %w", err)
	}
	digest, err := verifierDigest(keepass.s, accounts, salt)
	if err != nil {
		return Verifier{}, err
	}
	return Verifier{Algorithm: VerifierAlgorithm, Salt: hex.EncodeToString(salt), Digest: digest}, nil
}

/*@
ghost
decreases
pure func lowerHexSpec(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f')
}
@*/

// @ ensures res == (len(s) == n && forall i int :: { s[i] } 0 <= i && i < len(s) ==> lowerHexSpec(s[i]))
// @ decreases
func isLowerHex(s string, n int) (res bool) {
	if len(s) != n {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } 0 <= j && j < i ==> lowerHexSpec(s[j])
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('0' > c || c > '9') && ('a' > c || c > 'f') {
			return false
		}
	}
	return true
}

// Matches recomputes the digest; malformed verifiers never match.
//
// @ requires acc(keepass.Inner().Mem(), 1/16)
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ requires forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Inner().Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures v.Algorithm != VerifierAlgorithm ==> !ok && err == nil
// @ ensures len(v.Salt) != 32 ==> !ok && err == nil
// @ ensures (exists i int :: { v.Salt[i] } 0 <= i && i < len(v.Salt) && !lowerHexSpec(v.Salt[i])) ==> !ok && err == nil
// @ ensures ok ==> len(v.Digest) == 64
// @ decreases
func (v Verifier) Matches(keepass KeePassPassword, accounts []AccountPassword) (ok bool, err error) {
	if v.Algorithm != VerifierAlgorithm || !isLowerHex(v.Salt, 32) {
		return false, nil
	}
	salt, err := hex.DecodeString(v.Salt)
	if err != nil {
		return false, nil
	}
	expected, err := verifierDigest(keepass.s, accounts, salt)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(v.Digest)) == 1, nil
}

// LegacyAuthenticators recomputes the retired unsalted v2 authenticators
// only so that an older journal can be recognized and migrated.
//
// @ trusted
// @ decreases _
func LegacyAuthenticators(keepass KeePassPassword, accounts []AccountPassword) map[string]string {
	h := sha256.New()
	h.Write([]byte("nixos-nas/setup-password-fingerprint/v2\x00"))
	h.Write(keepass.s.bytes())
	key := h.Sum(nil)
	defer clear(key)
	out := map[string]string{}
	for _, a := range sortedInputs(accounts) {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(a.Username))
		mac.Write([]byte{0})
		mac.Write(a.Password.bytes())
		out[a.Username] = hex.EncodeToString(mac.Sum(nil))
	}
	return out
}

var errInvalidJSONString = errors.New("secret: invalid JSON string")

// @ requires forall i int :: { &out[i] } 0 <= i && i < len(out) ==> acc(&out[i])
// @ ensures res.Mem() && res.View() == seq[byte]{} && err === bad
// @ decreases
func failUnquote(out []byte, bad error) (res Secret, err error) {
	zero(out)
	// @ fold Secret{}.Mem()
	return Secret{}, bad
}

// @ ensures ok ==> esc >= 0x20
// @ decreases
func simpleJSONEscape(esc byte) (b byte, ok bool) {
	switch esc {
	case '"', '\\', '/':
		return esc, true
	case 'b':
		return '\b', true
	case 'f':
		return '\f', true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	}
	return 0, false
}

// UnquoteJSONString decodes one JSON string token into a secret without an
// intermediate Go string. Invalid escapes, lone surrogates, raw control
// characters and invalid UTF-8 are rejected.
//
// @ requires forall i int :: { &raw[i] } 0 <= i && i < len(raw) ==> acc(&raw[i], 1/64)
// @ ensures forall i int :: { &raw[i] } 0 <= i && i < len(raw) ==> acc(&raw[i], 1/64)
// @ ensures res.Mem()
// @ ensures err != nil ==> res.View() == seq[byte]{}
// @ ensures err == nil ==> len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"'
// @ ensures err == nil ==> forall j int :: { raw[j] } 0 < j && j < len(raw)-1 ==> raw[j] >= 0x20
// @ ensures err == nil ==> forall j int :: { raw[j] } 0 < j && j < len(raw)-1 && raw[j] == '"' ==> raw[j-1] == '\\'
// @ decreases
func UnquoteJSONString(raw []byte) (res Secret, err error) {
	// @ openDupPkgInv
	bad := errInvalidJSONString
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		// @ fold Secret{}.Mem()
		return Secret{}, bad
	}
	body := raw[1 : len(raw)-1]
	out := make([]byte, 0, len(body))
	// @ invariant forall j int :: { &raw[j] } 0 <= j && j < len(raw) ==> acc(&raw[j], 1/64)
	// @ invariant forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
	// @ invariant len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"'
	// @ invariant 0 <= i && i <= len(body)
	// @ invariant len(body) == len(raw)-2 && forall j int :: { &body[j] } 0 <= j && j < len(body) ==> &body[j] == &raw[j+1]
	// @ invariant forall j int :: { raw[j] } 1 <= j && j < i+1 ==> raw[j] >= 0x20
	// @ invariant forall j int :: { raw[j] } 1 <= j && j < i+1 && raw[j] == '"' ==> j > 1 && raw[j-1] == '\\'
	// @ decreases len(body) - i
	for i := 0; i < len(body); {
		c := body[i]
		switch {
		case c == '"' || c < 0x20:
			return failUnquote(out, bad)
		case c != '\\':
			// @ assert forall k int :: { &body[i:][k] } 0 <= k && k < len(body)-i ==> &body[i:][k] == &body[i+k]
			r, size := utf8.DecodeRune(body[i:])
			if r == utf8.RuneError && size <= 1 {
				return failUnquote(out, bad)
			}
			// @ assert raw[i+1] == c && raw[i+1] >= 0x20 && raw[i+1] != '"'
			// @ assert forall j int :: { raw[j] } i+1 < j && j < i+1+size ==> raw[j] == body[i:][j-(i+1)] && 0x80 <= raw[j] && raw[j] < 0xC0
			out = append( /*@ perm(1/128), @*/ out, body[i:i+size]...)
			i += size
			continue
		}
		if i+1 >= len(body) {
			return failUnquote(out, bad)
		}
		// @ ghost escStart := i
		// @ assert raw[escStart+1] == '\\'
		esc := body[i+1]
		i += 2
		if b, ok := simpleJSONEscape(esc); ok {
			out = append( /*@ perm(1/2), @*/ out, b)
		} else if esc == 'u' {
			r, ok := hex4(body, i)
			if !ok {
				return failUnquote(out, bad)
			}
			// @ assert forall j int :: { raw[j] } i+1 <= j && j < i+5 ==> raw[j] == body[j-1] && hexSpec(raw[j]) && raw[j] >= 0x20 && raw[j] != '"'
			i += 4
			if utf16.IsSurrogate(r) {
				if r >= 0xdc00 || i+6 > len(body) || body[i] != '\\' || body[i+1] != 'u' {
					return failUnquote(out, bad)
				}
				lo, ok := hex4(body, i+2)
				if !ok || lo < 0xdc00 || lo > 0xdfff {
					return failUnquote(out, bad)
				}
				// @ assert raw[i+1] == '\\' && raw[i+2] == 'u'
				// @ assert forall j int :: { raw[j] } i+3 <= j && j < i+7 ==> raw[j] == body[j-1] && hexSpec(raw[j]) && raw[j] >= 0x20 && raw[j] != '"'
				i += 6
				r = utf16.DecodeRune(r, lo)
			}
			out = utf8.AppendRune(out, r)
		} else {
			return failUnquote(out, bad)
		}
		// @ assert raw[escStart+1] == '\\' && raw[escStart+2] == esc && raw[escStart+2] >= 0x20
	}
	return FromBytes(out), nil
}

// @ requires forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/128)
// @ requires 0 <= at
// @ ensures forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/128)
// @ ensures ok ==> at+4 <= len(b)
// @ ensures ok ==> forall k int :: { b[k] } at <= k && k < at+4 ==> hexSpec(b[k])
// @ decreases
func hex4(b []byte, at int) (v rune, ok bool) {
	if at+4 > len(b) {
		return 0, false
	}
	// @ invariant forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/128)
	// @ invariant 0 <= i0 && i0 <= 4
	// @ invariant forall k int :: { b[k] } at <= k && k < at+i0 ==> hexSpec(b[k])
	// @ decreases 4 - i0
	for i0 := 0; i0 < 4; i0++ {
		c := b[at+i0]
		switch {
		case '0' <= c && c <= '9':
			v = v<<4 | rune(c-'0')
		case 'a' <= c && c <= 'f':
			v = v<<4 | rune(c-'a'+10)
		case 'A' <= c && c <= 'F':
			v = v<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}
