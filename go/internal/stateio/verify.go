package stateio

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"unicode/utf8"
)

// @ requires forall i int :: { &raw[i] } 0 <= i && i < len(raw) ==> acc(&raw[i], 1/2)
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i], 1/2)
func decodeKey(raw []byte) (res []byte, err error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 64 || len(raw) > 256 {
		return nil, errors.New("invalid format: must be 64-256 hex digits")
	}
	key, err := hex.DecodeString(string(raw))
	if err != nil {
		return nil, errors.New("invalid format: must be 64-256 hex digits")
	}
	if len(bytes.Trim(key, "\x00")) == 0 {
		return nil, errors.New("must not be all zeros")
	}
	// @ assert 64 <= len(raw) && len(raw) <= 256
	return key, nil
}

func digestPath(filename string) (string, error) {
	root, err := os.OpenRoot(path.Dir(filename))
	if err != nil {
		return "", err
	}
	defer root.Close()

	items, err := authorityTree(root, path.Base(filename))
	if err != nil {
		return "", err
	}
	digest := sha256.New()
	// @ invariant forall i int :: { &items[i] } 0 <= i && i < len(items) ==> acc(&items[i]) && items[i].info != nil
	for _, item := range items {
		if !utf8.ValidString(item.relative) {
			return "", errors.New("invalid UTF-8 in state authority")
		}
		kind := "f"
		if item.info.IsDir() {
			kind = "d"
		}
		fmt.Fprintf(digest, "%s\x00%s\x00%o\x00", kind, item.relative, item.info.Mode().Perm())
		if !item.info.IsDir() {
			file, err := openRegular(root, item.name)
			if err != nil {
				return "", err
			}
			_, copyErr := io.Copy(digest, file)
			if err := errors.Join(copyErr, file.Close()); err != nil {
				return "", err
			}
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func position(base, name string) string {
	if name == base {
		return "."
	}
	return strings.TrimPrefix(name, base+"/")
}
