package identity

import (
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"unicode/utf8"
)

const redacted = "[REDACTED]"

// secretText holds a credential and redacts itself under every formatting
// and encoding path. The secret package has no HTTP sink, so the typed
// wrappers below expose Reveal for request headers and bodies only.
type secretText struct{ value *string }

func (secretText) String() string               { return redacted }
func (secretText) GoString() string             { return redacted }
func (secretText) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, redacted) }
func (secretText) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (secretText) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (s secretText) reveal() string {
	if s.value == nil {
		return ""
	}
	return *s.value
}

// Token is an Authentik API token.
type Token struct{ secretText }

// Password is an account password from a transient plan.
type Password struct{ secretText }

// APIKey is a Syncthing API key.
type APIKey struct{ secretText }

// MarshalJSON redacts.
func (Token) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalJSON redacts.
func (Password) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalJSON redacts.
func (APIKey) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

const (
	maxTokenRunes    = 4096
	maxPasswordRunes = 4096
)

// NewToken validates a token: 1 to 4096 characters without whitespace or controls.
func NewToken(s string) (Token, error) {
	if s == "" || utf8.RuneCountInString(s) > maxTokenRunes || !utf8.ValidString(s) || hasControl(s) || containsSpace(s) {
		return Token{}, syncErr("Authentik token is empty or malformed")
	}
	return Token{secretText{&s}}, nil
}

// NewPassword validates exactly one non-empty line of at most 4096 characters.
func NewPassword(s string) (Password, error) {
	if s == "" || utf8.RuneCountInString(s) > maxPasswordRunes || !utf8.ValidString(s) || hasLineBreakOrNUL(s) {
		return Password{}, syncErr("password must contain exactly one non-empty line")
	}
	return Password{secretText{&s}}, nil
}

// NewAPIKey validates a Syncthing API key.
func NewAPIKey(s string) (APIKey, error) {
	if s == "" || utf8.RuneCountInString(s) > maxTokenRunes || !utf8.ValidString(s) || hasControl(s) || containsSpace(s) {
		return APIKey{}, syncErr("Syncthing API key is malformed")
	}
	return APIKey{secretText{&s}}, nil
}

// Reveal returns the token for an Authorization header.
func (t Token) Reveal() string { return t.reveal() }

// Reveal returns the password for a request body.
func (p Password) Reveal() string { return p.reveal() }

// Reveal returns the key for a request header.
func (k APIKey) Reveal() string { return k.reveal() }

func containsSpace(s string) bool {
	for _, r := range s {
		if r == ' ' || r == 0xa0 || r == 0x2028 || r == 0x2029 || r == 0x3000 {
			return true
		}
	}
	return false
}

func hasLineBreakOrNUL(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 || s[i] == '\n' || s[i] == '\r' {
			return true
		}
	}
	return false
}

// maxCredentialFileBytes bounds how much of a credential file is read.
const maxCredentialFileBytes = 64 * 1024

// trimSurroundingWhitespace removes ASCII whitespace around file content.
func trimSurroundingWhitespace(s string) string {
	start, end := 0, len(s)
	for start < end && isASCIISpace(s[start]) {
		start++
	}
	for end > start && isASCIISpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isASCIISpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

// ReadTokenFile reads an Authentik token from a regular file. kind names the
// credential in error messages.
func ReadTokenFile(path, kind string) (Token, error) {
	text, err := readBoundedText(path, maxCredentialFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return Token{}, syncErr("Authentik %s token is missing: %s", kind, path)
		}
		return Token{}, err
	}
	token, err := NewToken(trimSurroundingWhitespace(text))
	if err != nil {
		return Token{}, syncErr("Authentik %s token is empty or malformed", kind)
	}
	return token, nil
}

// readBoundedText reads a regular file of at most limit bytes as UTF-8.
func readBoundedText(path string, limit int64) (string, error) {
	// #nosec G304 -- token mode uses configured paths; Syncthing reads run under its service account.
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", &fs.PathError{Op: "read", Path: path, Err: fs.ErrInvalid}
	}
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
