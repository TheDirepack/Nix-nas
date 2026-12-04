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
pure func accountSecrets(xs seq[AccountPassword]) seq[Secret] {
	return len(xs) == 0 ? seq[Secret]{} : accountSecrets(xs[:len(xs)-1]) ++ seq[Secret]{ xs[len(xs)-1].Password }
}

ghost
ensures forall i int :: { xs[i] } 0 <= i && i < len(xs) ==> xs[i].Password elem accountSecrets(xs)
decreases len(xs)
func accountSecretsCover(xs seq[AccountPassword]) {
	if len(xs) > 0 {
		accountSecretsCover(xs[:len(xs)-1])
		assert forall i int :: { xs[:len(xs)-1][i] } 0 <= i && i < len(xs)-1 ==> xs[:len(xs)-1][i] == xs[i]
	}
}
@*/

// @ trusted
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/64)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/64)
// @ ensures len(out) == len(accounts)
// @ ensures forall i int :: { &out[i] } 0 <= i && i < len(out) ==> acc(&out[i])
// @ ensures forall i int :: { out[i] } 0 <= i && i < len(out) ==> out[i] elem seq(accounts)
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

// appendPythonJSONString matches json.dumps(ensure_ascii=True).
//
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ requires forall i int :: { &s[i] } 0 <= i && i < len(s) ==> acc(&s[i], 1/64)
// @ ensures forall i int :: { &s[i] } 0 <= i && i < len(s) ==> acc(&s[i], 1/64)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ decreases
func appendPythonJSONString(dst, s []byte) (res []byte) {
	// @ ghost s0 := s
	dst = append( /*@ perm(1/2), @*/ dst, '"')
	// @ invariant forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
	// @ invariant forall i int :: { &s0[i] } 0 <= i && i < len(s0) ==> acc(&s0[i], 1/64)
	// @ invariant 0 <= len(s) && len(s) <= len(s0) && s === s0[len(s0)-len(s):]
	// @ decreases len(s)
	for len(s) > 0 {
		// @ assert forall i int :: { &s[i] } 0 <= i && i < len(s) ==> &s[i] == &s0[len(s0)-len(s)+i]
		r, size := utf8.DecodeRune(s)
		s = s[size:]
		switch {
		case r == '"':
			dst = append( /*@ perm(1/2), @*/ dst, '\\', '"')
		case r == '\\':
			dst = append( /*@ perm(1/2), @*/ dst, '\\', '\\')
		case r == '\n':
			dst = append( /*@ perm(1/2), @*/ dst, '\\', 'n')
		case r == '\r':
			dst = append( /*@ perm(1/2), @*/ dst, '\\', 'r')
		case r == '\t':
			dst = append( /*@ perm(1/2), @*/ dst, '\\', 't')
		case r == '\b':
			dst = append( /*@ perm(1/2), @*/ dst, '\\', 'b')
		case r == '\f':
			dst = append( /*@ perm(1/2), @*/ dst, '\\', 'f')
		case r >= 0x20 && r <= 0x7e:
			dst = append( /*@ perm(1/2), @*/ dst, byte(r))
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			dst = fmt.Appendf(dst, `\u%04x\u%04x`, hi, lo)
		default:
			dst = fmt.Appendf(dst, `\u%04x`, r)
		}
	}
	return append( /*@ perm(1/2), @*/ dst, '"')
}

// verifierMaterial is json.dumps({"keepass": ..., "accounts": sorted(...)},
// sort_keys=True, separators=(",", ":")).
//
// @ requires acc(keepass.Mem(), 1/16)
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ requires forall s Secret :: { s elem accountSecrets(seq(accounts)) } s elem accountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem accountSecrets(seq(accounts)) } s elem accountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ decreases
func verifierMaterial(keepass Secret, accounts []AccountPassword) (res []byte) {
	// @ accountSecretsCover(seq(accounts))
	// @ ghost all := accountSecrets(seq(accounts))
	out := []byte(`{"accounts":[`)
	sorted := sortedInputs(accounts)
	// @ invariant forall j int :: { &sorted[j] } 0 <= j && j < len(sorted) ==> acc(&sorted[j])
	// @ invariant forall j int :: { &accounts[j] } 0 <= j && j < len(accounts) ==> acc(&accounts[j], 1/64)
	// @ invariant forall j int :: { sorted[j] } 0 <= j && j < len(sorted) ==> sorted[j] elem seq(accounts)
	// @ invariant forall j int :: { accounts[j] } 0 <= j && j < len(accounts) ==> accounts[j].Password elem all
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
		// @ assert a elem seq(accounts)
		// @ assert exists k int :: { accounts[k] } 0 <= k && k < len(accounts) && accounts[k] == a
		pw := a.Password.bytes()
		// @ unfold acc(a.Password.Mem(), 1/16)
		out = appendPythonJSONString(out, pw)
		// @ fold acc(a.Password.Mem(), 1/16)
		out = append( /*@ perm(1/2), @*/ out, ']')
	}
	out = append( /*@ perm(1/2), @*/ out, []byte(`],"keepass":`)...)
	kp := keepass.bytes()
	// @ unfold acc(keepass.Mem(), 1/16)
	out = appendPythonJSONString(out, kp)
	// @ fold acc(keepass.Mem(), 1/16)
	return append( /*@ perm(1/2), @*/ out, '}')
}

// @ requires acc(keepass.Mem(), 1/16)
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ requires forall s Secret :: { s elem accountSecrets(seq(accounts)) } s elem accountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem accountSecrets(seq(accounts)) } s elem accountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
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
// @ requires forall s Secret :: { s elem accountSecrets(seq(accounts)) } s elem accountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Inner().Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem accountSecrets(seq(accounts)) } s elem accountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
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
// @ requires forall s Secret :: { s elem accountSecrets(seq(accounts)) } s elem accountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Inner().Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem accountSecrets(seq(accounts)) } s elem accountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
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
			r, size := utf8.DecodeRune(body[i:])
			if r == utf8.RuneError && size <= 1 {
				return failUnquote(out, bad)
			}
			out = append( /*@ perm(1/128), @*/ out, body[i:i+size]...)
			i += size
			continue
		}
		if i+1 >= len(body) {
			return failUnquote(out, bad)
		}
		esc := body[i+1]
		i += 2
		switch esc {
		case '"', '\\', '/':
			out = append( /*@ perm(1/2), @*/ out, esc)
		case 'b':
			out = append( /*@ perm(1/2), @*/ out, '\b')
		case 'f':
			out = append( /*@ perm(1/2), @*/ out, '\f')
		case 'n':
			out = append( /*@ perm(1/2), @*/ out, '\n')
		case 'r':
			out = append( /*@ perm(1/2), @*/ out, '\r')
		case 't':
			out = append( /*@ perm(1/2), @*/ out, '\t')
		case 'u':
			r, ok := hex4(body, i)
			if !ok {
				return failUnquote(out, bad)
			}
			i += 4
			if utf16.IsSurrogate(r) {
				if r >= 0xdc00 || i+6 > len(body) || body[i] != '\\' || body[i+1] != 'u' {
					return failUnquote(out, bad)
				}
				lo, ok := hex4(body, i+2)
				if !ok || lo < 0xdc00 || lo > 0xdfff {
					return failUnquote(out, bad)
				}
				i += 6
				r = utf16.DecodeRune(r, lo)
			}
			out = utf8.AppendRune(out, r)
		default:
			return failUnquote(out, bad)
		}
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
	// @ invariant forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/256)
	// @ invariant forall i int :: { &b[at : at+4][i] } 0 <= i && i < 4 ==> acc(&b[at : at+4][i], 1/256)
	// @ invariant 0 <= i0 && i0 <= 4
	// @ invariant forall k int :: { b[k] } at <= k && k < at+i0 ==> hexSpec(b[k])
	// @ decreases 4 - i0
	for _, c := range b[at : at+4] /*@ with i0 @*/ {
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
