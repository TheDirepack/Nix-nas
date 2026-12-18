package setupconfig

import (
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/privfile"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

const (
	// maxSecretInputRunes is one maximal secret line plus a CRLF terminator and
	// one probe character.
	maxSecretInputRunes = secret.MaxLineRunes + 3
	maxSecretLineRunes  = secret.MaxLineRunes
)

func isControl(r rune) bool { return r < 32 || r == 127 }

// NormalizeSecretLine accepts exactly one secret line, with at most one
// trailing LF, CR or CRLF removed, and returns it as a Secret. The caller
// keeps ownership of raw and should zero it.
func NormalizeSecretLine(raw []byte, label string) (secret.Secret, error) {
	if !utf8.Valid(raw) || utf8.RuneCount(raw) > maxSecretInputRunes-1 {
		return secret.Secret{}, setupErrorf("%s is too long or malformed", label)
	}
	for _, c := range raw {
		if c == 0 {
			return secret.Secret{}, setupErrorf("%s is too long or malformed", label)
		}
	}
	n, ok := setuprule.SecretLine(raw)
	if !ok || utf8.RuneCount(raw[:n]) > maxSecretLineRunes {
		return secret.Secret{}, setupErrorf("%s must contain exactly one non-empty line without control characters", label)
	}
	return secret.FromBytes(append([]byte(nil), raw[:n]...)), nil
}

// readBounded reads at most maxSecretInputRunes characters or to EOF and
// rejects invalid UTF-8 in what it keeps. The caller must zero the result.
func readBounded(r io.Reader) ([]byte, error) {
	buf := make([]byte, maxSecretInputRunes*utf8.UTFMax)
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			clear(buf)
			return nil, err
		}
	}
	end := 0
	for runes := 0; end < n && runes < maxSecretInputRunes; runes++ {
		c, size := utf8.DecodeRune(buf[end:n])
		if c == utf8.RuneError && size <= 1 {
			clear(buf)
			return nil, errInvalidUTF8
		}
		end += size
	}
	clear(buf[end:])
	return buf[:end], nil
}

var errInvalidUTF8 = errors.New("invalid UTF-8")

// ReadSecretStdin reads one secret line from r (normally os.Stdin) with the
// same bounds as NormalizeSecretLine.
func ReadSecretStdin(r io.Reader, label string) (secret.Secret, error) {
	buf, err := readBounded(r)
	if err != nil {
		if errors.Is(err, errInvalidUTF8) {
			return secret.Secret{}, setupErrorf("%s is too long or malformed", label)
		}
		return secret.Secret{}, setupErrorf("Unable to read %s: %v", label, err)
	}
	defer clear(buf)
	return NormalizeSecretLine(buf, label)
}

// ReadPasswordFile reads one secret line from a regular file that is neither
// a symlink, nor accessible to group or other, nor owned by another user.
func ReadPasswordFile(path, label string) (secret.Secret, error) {
	file, err := privfile.Open(path, os.Geteuid())
	if err != nil {
		problem, _ := privfile.ProblemOf(err)
		switch problem {
		case privfile.CannotOpen:
			return secret.Secret{}, setupErrorf("Unable to open %s password file %s without following symlinks: %v", label, path, errors.Unwrap(err))
		case privfile.CannotStat:
			return secret.Secret{}, setupErrorf("Unable to inspect %s password file %s: %v", label, path, errors.Unwrap(err))
		case privfile.NotRegular:
			return secret.Secret{}, setupErrorf("%s password file is not a regular file: %s", label, path)
		case privfile.WrongOwner:
			return secret.Secret{}, setupErrorf("%s password file must be owned by the invoking user: %s", label, path)
		case privfile.UntrustedParent:
			return secret.Secret{}, setupErrorf("the directory of %s password file must be owned by root or the invoking user and not writable by group or other: %s", label, path)
		case privfile.GroupOrOther:
			return secret.Secret{}, setupErrorf("%s password file must not be readable or writable by group/other: %s", label, path)
		}
		return secret.Secret{}, setupErrorf("%s password file must not be readable or writable by group/other: %s", label, path)
	}
	defer file.Close()
	buf, err := readBounded(file)
	if err != nil {
		if errors.Is(err, errInvalidUTF8) {
			return secret.Secret{}, setupErrorf("%s password file is not valid UTF-8: %s", label, path)
		}
		return secret.Secret{}, setupErrorf("Unable to read %s password file %s: %v", label, path, err)
	}
	defer clear(buf)
	return NormalizeSecretLine(buf, fmt.Sprintf("%s password file %s", label, path))
}

// ValidateKeePassPasswordStrength enforces the floor for the only secret that
// protects the KDBX and ZFS key. The rule lives in secret.NewStrongKeePassPassword;
// administrator may be nil. The returned password aliases password.
func ValidateKeePassPasswordStrength(password secret.Secret, administrator *secret.Secret) (secret.StrongKeePassPassword, error) {
	plain, err := secret.NewKeePassPassword(password)
	if err != nil {
		return secret.StrongKeePassPassword{}, &SetupError{Msg: err.Error()}
	}
	strong, err := secret.NewStrongKeePassPassword(plain, administrator)
	if err != nil {
		return secret.StrongKeePassPassword{}, &SetupError{Msg: err.Error()}
	}
	return strong, nil
}
