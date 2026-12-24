// +gobra

package secret

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"

	"golang.org/x/crypto/scrypt"
)

// VerifierAlgorithm names the only accepted journal password verifier: scrypt
// over the SHA-256 of length-prefixed fields.
const VerifierAlgorithm = "fields-sha256-scrypt-n131072-r8-p1"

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

/*@
ghost
decreases
pure func fieldSpec(value seq[byte]) seq[byte] {
	return strSeq(strconv.ItoaSpec(len(value)) + ":") ++ value
}

ghost
requires forall i int :: { xs[i] } 0 <= i && i < len(xs) ==> xs[i].Password elem all
requires forall s Secret :: { s elem all } s elem all ==> acc(s.Mem(), _)
decreases len(xs)
pure func accountFields(xs seq[AccountPassword], all seq[Secret]) seq[byte] {
	return len(xs) == 0 ? seq[byte]{} :
		accountFields(xs[:len(xs)-1], all) ++ fieldSpec(strSeq(xs[len(xs)-1].Username)) ++ fieldSpec(xs[len(xs)-1].Password.View())
}
@*/

// writeField hashes the length before the value, so no two lists of fields
// hash the same bytes.
//
// @ requires h != nil && h.Mem()
// @ requires forall i int :: { &value[i] } 0 <= i && i < len(value) ==> acc(&value[i], 1/128)
// @ ensures forall i int :: { &value[i] } 0 <= i && i < len(value) ==> acc(&value[i], 1/128)
// @ ensures h.Mem() && h.Written() == old(h.Written()) ++ fieldSpec(seq(value))
// @ decreases
func writeField(h hash.Hash, value []byte) {
	_, _ = h.Write([]byte(strconv.Itoa(len(value)) + ":"))
	_, _ = h.Write(value)
}

// @ requires h != nil && h.Mem() && acc(s.Mem(), 1/32)
// @ ensures h.Mem() && acc(s.Mem(), 1/32) && h.Written() == old(h.Written()) ++ fieldSpec(s.View())
// @ decreases
func writeSecret(h hash.Hash, s Secret) {
	value := s.bytes()
	// @ unfold acc(s.Mem(), 1/32)
	writeField(h, value)
	// @ fold acc(s.Mem(), 1/32)
}

// writeInputs hashes every password with the name it belongs to, in order.
//
// @ requires h != nil && h.Mem() && h.Written() == seq[byte]{}
// @ requires acc(keepass.Mem(), 1/16)
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ requires forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures h.Mem()
// @ ensures forall i int :: { accounts[i] } 0 <= i && i < len(accounts) ==> accounts[i].Password elem AccountSecrets(seq(accounts))
// @ ensures h.Written() == fieldSpec(strSeq(VerifierAlgorithm)) ++ fieldSpec(keepass.View()) ++ accountFields(seq(accounts), AccountSecrets(seq(accounts)))
// @ decreases
func writeInputs(h hash.Hash, keepass Secret, accounts []AccountPassword) {
	// @ ghost accounts0 := seq(accounts)
	// @ AccountSecretsCover(accounts0)
	// @ ghost all := AccountSecrets(accounts0)
	writeField(h, []byte(VerifierAlgorithm))
	writeSecret(h, keepass)
	// @ ghost prefix := h.Written()
	// @ invariant 0 <= i && i <= len(accounts)
	// @ invariant h.Mem()
	// @ invariant forall j int :: { &accounts[j] } 0 <= j && j < len(accounts) ==> acc(&accounts[j], 1/32)
	// @ invariant seq(accounts) == accounts0
	// @ invariant forall j int :: { accounts0[j] } 0 <= j && j < len(accounts0) ==> accounts0[j].Password elem all
	// @ invariant forall s Secret :: { s elem all } s elem all ==> acc(s.Mem(), 1/16)
	// @ invariant h.Written() == prefix ++ accountFields(accounts0[:i], all)
	// @ decreases len(accounts) - i
	for i := 0; i < len(accounts); i++ {
		a := accounts[i]
		// @ assert a == accounts0[i]
		// @ ghost done := accountFields(accounts0[:i], all)
		writeField(h, []byte(a.Username))
		writeSecret(h, a.Password)
		// @ ghost nxt := accounts0[:i+1]
		// @ assert len(nxt) == i+1 && nxt[i] == a && nxt[:i] == accounts0[:i]
		// @ assert accountFields(nxt, all) == done ++ fieldSpec(strSeq(a.Username)) ++ fieldSpec(a.Password.View())
	}
	// @ assert accounts0[:len(accounts)] == accounts0
}

// @ requires acc(keepass.Mem(), 1/16)
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ requires forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ requires forall i int :: { &salt[i] } 0 <= i && i < len(salt) ==> acc(&salt[i], 1/2)
// @ ensures forall i int :: { &salt[i] } 0 <= i && i < len(salt) ==> acc(&salt[i], 1/2)
// @ ensures err == nil ==> len(res) == 64
// @ decreases
func verifierDigest(keepass Secret, accounts []AccountPassword, salt []byte) (res string, err error) {
	h := sha256.New()
	writeInputs(h, keepass, accounts)
	material := h.Sum(nil)
	defer zero(material)
	key, err := scrypt.Key(material, salt, 1<<17, 8, 1, 32)
	if err != nil {
		return "", fmt.Errorf("secret: scrypt: %w", err)
	}
	return hex.EncodeToString(key), nil
}

// NewVerifier salts and derives a fresh journal verifier. It refuses to cover
// the KeePass password alone: a guess would then need no account password.
//
// @ requires acc(keepass.Inner().Mem(), 1/16)
// @ requires forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ requires forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures acc(keepass.Inner().Mem(), 1/16)
// @ ensures forall i int :: { &accounts[i] } 0 <= i && i < len(accounts) ==> acc(&accounts[i], 1/32)
// @ ensures forall s Secret :: { s elem AccountSecrets(seq(accounts)) } s elem AccountSecrets(seq(accounts)) ==> acc(s.Mem(), 1/16)
// @ ensures len(accounts) == 0 ==> err != nil
// @ ensures err == nil ==> res.Algorithm == VerifierAlgorithm && len(res.Salt) == 32 && len(res.Digest) == 64
// @ decreases
func NewVerifier(keepass KeePassPassword, accounts []AccountPassword) (res Verifier, err error) {
	if len(accounts) == 0 {
		return Verifier{}, errors.New("secret: a verifier needs an account password")
	}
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
