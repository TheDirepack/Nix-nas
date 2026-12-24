package stateio

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i], 1/2)
func readKey(keyPath string) (res []byte, err error) {
	raw, err := os.ReadFile(keyPath) // #nosec G304 G703 -- the configuration selects the local signing key path
	if err != nil {
		return nil, fmt.Errorf("State bundle authentication key is unavailable: %s", keyPath)
	}
	key, err := decodeKey(raw)
	if err != nil {
		return nil, fmt.Errorf("State bundle authentication key at %s: %w", keyPath, err)
	}
	return key, nil
}

// sign returns the hex HMAC-SHA256 of the manifest bytes under the key at
// keyPath, the value verifySignature accepts.
func sign(keyPath string, manifest io.Reader) (string, error) {
	key, err := readKey(keyPath)
	if err != nil {
		return "", err
	}
	sum, err := manifestMAC(key, manifest)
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
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func manifestMAC(key []byte, manifest io.Reader) (res []byte, err error) {
	mac := hmac.New(sha256.New, key)
	if _, err := io.Copy(mac, manifest); err != nil {
		return nil, err
	}
	return mac.Sum(nil), nil
}
