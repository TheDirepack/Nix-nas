package identity

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

const maxPasswordRunes = 4096

// newPassword takes one nonempty line of text without control characters.
func newPassword(s string) (secret.Secret, error) {
	password := secret.FromBytes([]byte(s))
	if !utf8.ValidString(s) || password.Empty() || password.RuneCount() > maxPasswordRunes || password.HasControl() {
		password.Destroy()
		return secret.Secret{}, syncErr("password must contain exactly one non-empty line")
	}
	return password, nil
}

// ReadTokenFile reads an Authentik token from a regular file. kind names the
// credential in error messages.
func ReadTokenFile(path, kind string) (secret.APIToken, error) {
	file, err := openRegular(path)
	if err != nil {
		if os.IsNotExist(err) {
			return secret.APIToken{}, syncErr("Authentik %s token is missing: %s", kind, path)
		}
		return secret.APIToken{}, err
	}
	defer file.Close()
	collector := secret.NewCollector()
	defer collector.Wipe()
	if _, err := collector.ReadFrom(file); err != nil {
		return secret.APIToken{}, err
	}
	token, err := secret.NewAPIToken(secret.TrimTrailingNewlines(collector.Secret()), "token")
	if err != nil {
		return secret.APIToken{}, syncErr("Authentik %s token is empty or malformed", kind)
	}
	return token, nil
}

// openRegular opens a regular file and never waits for a pipe's writer.
func openRegular(path string) (*os.File, error) {
	// #nosec G304 -- paths are configured, or read under the Syncthing account.
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = &fs.PathError{Op: "read", Path: path, Err: fs.ErrInvalid}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// readBoundedText reads a regular file of at most limit bytes as UTF-8.
func readBoundedText(path string, limit int64) (string, error) {
	file, err := openRegular(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > limit {
		return "", &fs.PathError{Op: "read", Path: path, Err: fmt.Errorf("file exceeds %d bytes", limit)}
	}
	if !utf8.Valid(data) {
		return "", &fs.PathError{Op: "read", Path: path, Err: fmt.Errorf("file is not valid UTF-8")}
	}
	return string(data), nil
}
