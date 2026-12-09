// +gobra

package secret

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Argon2id parameters for the Vaultwarden admin token: t=3, m=64 MiB, p=4.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	bcryptCost   = 12
)

// PHC is an encoded Argon2id digest suitable for Vaultwarden's ADMIN_TOKEN.
type PHC struct{ s Secret }

// Argon2idPHC hashes a validated atom with a fresh salt.
//
// @ requires acc(a.Inner().Mem(), 1/16)
// @ ensures acc(a.Inner().Mem(), 1/16)
// @ ensures err == nil ==> res.Inner().Mem()
// @ decreases
func Argon2idPHC(a Atom) (res PHC, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return PHC{}, fmt.Errorf("secret: random source: %w", err)
	}
	key := argon2.IDKey(a.s.bytes(), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	enc := base64.RawStdEncoding
	out := fmt.Appendf(nil, "$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, enc.EncodeToString(salt), enc.EncodeToString(key))
	zero(key)
	return PHC{s: FromBytes(out)}, nil
}

/*@
ghost
decreases
pure func (p PHC) Inner() Secret { return p.s }

ghost
ensures !res
decreases
pure func (p PHC) IsLit() (res bool) { return false }

ghost
decreases
pure func (p PHC) Text() string { return "" }
@*/

// @ requires acc(p.Inner().Mem(), 1/32)
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures acc(p.Inner().Mem(), 1/32)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == old(seq(dst)) ++ p.Inner().View()
// @ decreases
func (p PHC) appendTo(dst []byte) (res []byte) { return p.s.appendRaw(dst) }

// @ ensures res == p.Inner()
// @ decreases
// @ pure
func (p PHC) secret() (res Secret) { return p.s }

// BcryptHash is an encoded bcrypt digest for ntfy's NTFY_AUTH_USERS.
type BcryptHash struct{ s Secret }

// Bcrypt hashes a validated atom at cost 12.
//
// @ requires acc(a.Inner().Mem(), 1/16)
// @ ensures acc(a.Inner().Mem(), 1/16)
// @ ensures err == nil ==> res.Inner().Mem()
// @ decreases
func Bcrypt(a Atom) (res BcryptHash, err error) {
	out, err := bcrypt.GenerateFromPassword(a.s.bytes(), bcryptCost)
	if err != nil {
		return BcryptHash{}, fmt.Errorf("secret: bcrypt: %w", err)
	}
	return BcryptHash{s: FromBytes(out)}, nil
}

/*@
ghost
decreases
pure func (b BcryptHash) Inner() Secret { return b.s }

ghost
ensures !res
decreases
pure func (b BcryptHash) IsLit() (res bool) { return false }

ghost
decreases
pure func (b BcryptHash) Text() string { return "" }
@*/

// @ requires acc(b.Inner().Mem(), 1/32)
// @ requires forall i int :: { &dst[i] } 0 <= i && i < len(dst) ==> acc(&dst[i])
// @ ensures acc(b.Inner().Mem(), 1/32)
// @ ensures forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
// @ ensures seq(res) == old(seq(dst)) ++ b.Inner().View()
// @ decreases
func (b BcryptHash) appendTo(dst []byte) (res []byte) { return b.s.appendRaw(dst) }

// @ ensures res == b.Inner()
// @ decreases
// @ pure
func (b BcryptHash) secret() (res Secret) { return b.s }

// Fingerprint matches sha256sum on the hex-encoded ZFS key file.
//
// @ requires acc(k.Inner().Mem(), 1/16)
// @ ensures acc(k.Inner().Mem(), 1/16)
// @ decreases
func (k HexKey) Fingerprint() string {
	return fmt.Sprintf("%x", sha256.Sum256(k.s.bytes()))
}
