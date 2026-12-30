package stateio

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/privfile"
)

// maxKeyBytes leaves room for white space around the longest key.
const maxKeyBytes = 1024

// readKey accepts only a private file of the present user, like every other
// secret. It is trusted because Gobra does not read privfile, and because no
// permission says that decodeKey keeps nothing of the text that is cleared.
//
// @ trusted
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func readKey(keyPath string) (res []byte, err error) {
	file, err := privfile.Open(keyPath, os.Geteuid())
	if err != nil {
		return nil, fmt.Errorf("State bundle authentication key is unavailable: %w", err)
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxKeyBytes+1))
	defer clear(raw)
	if err != nil {
		return nil, fmt.Errorf("State bundle authentication key is unavailable: %w", err)
	}
	if len(raw) > maxKeyBytes {
		return nil, fmt.Errorf("State bundle authentication key at %s is longer than %d bytes", keyPath, maxKeyBytes)
	}
	key, err := decodeKey(raw)
	if err != nil {
		return nil, fmt.Errorf("State bundle authentication key at %s: %w", keyPath, err)
	}
	return key, nil
}

// wipe overwrites a key that is no longer needed.
//
// @ trusted
// @ preserves forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i])
// @ decreases
func wipe(b []byte) { clear(b) }

// sign returns the hex HMAC-SHA256 of the manifest bytes under the key at
// keyPath, the value verifySignature accepts.
func sign(keyPath string, manifest io.Reader) (string, error) {
	key, err := readKey(keyPath)
	if err != nil {
		return "", err
	}
	sum, err := manifestMAC(key, manifest)
	wipe(key)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum), nil
}

func verifySignature(keyPath, signature string, manifest io.Reader) error {
	key, err := readKey(keyPath)
	if err != nil {
		return err
	}
	sum, err := manifestMAC(key, manifest)
	wipe(key)
	if err != nil {
		return err
	}
	expected, err := hex.DecodeString(signature)
	if err != nil || !hmac.Equal(sum, expected) {
		return errors.New("State bundle authentication failed: the bundle was changed or made with another key")
	}
	// @ assert hmac.Equal(sum, expected)
	return nil
}

// manifestMAC passes the sha256.New function value, which Gobra cannot encode.
//
// @ trusted
// @ preserves forall i int :: { &key[i] } 0 <= i && i < len(key) ==> acc(&key[i], 1/2)
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func manifestMAC(key []byte, manifest io.Reader) (res []byte, err error) {
	mac := hmac.New(sha256.New, key)
	if _, err := io.Copy(mac, manifest); err != nil {
		return nil, err
	}
	return mac.Sum(nil), nil
}
