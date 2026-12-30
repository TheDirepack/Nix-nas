package cockpitapi

import (
	"crypto/subtle"
	"net/http"
	"os"
	"strings"
)

// SetupCodePath holds the code that the screen of the NAS shows until setup is
// complete. nas-setup writes a new one at each start.
const (
	SetupCodePath    = "/run/nas-first-start/web-code"
	setupCodeLetters = 12
)

// signedIn compares the password of the request with the setup code. The browser
// asks for it, so the wizard needs no page, cookie or token for its login. The code
// has 49 random bits, which nobody can guess through this API.
func (a *App) signedIn(r *http.Request) bool {
	_, entered, ok := r.BasicAuth()
	if !ok {
		return false
	}
	raw, err := os.ReadFile(a.Cfg.SetupCode)
	code := plainCode(string(raw))
	// An empty or cut file must not admit an empty password.
	if err != nil || len(code) != setupCodeLetters {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(plainCode(entered)), []byte(code)) == 1
}

// plainCode drops what only helps to read the code or comes from typing it.
func plainCode(text string) string {
	return strings.NewReplacer("-", "", " ", "", "\n", "").Replace(strings.ToLower(text))
}
