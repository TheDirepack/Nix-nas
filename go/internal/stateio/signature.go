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

func verifySignature(keyPath, signature string, manifest io.Reader) error {
	raw, err := os.ReadFile(keyPath) // #nosec G304 G703 -- the installed wrapper selects the local signing key path
	if err != nil {
		return fmt.Errorf("state bundle signing key is unavailable: %s", keyPath)
	}
	key, err := decodeKey(raw)
	if err != nil {
		return fmt.Errorf("state bundle signing key at %s: %w", keyPath, err)
	}
	sum, err := manifestMAC(key, manifest)
	if err != nil {
		return err
	}
	expected, err := hex.DecodeString(signature)
	if err != nil || !hmac.Equal(sum, expected) {
		return errors.New("State bundle signature verification failed")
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
