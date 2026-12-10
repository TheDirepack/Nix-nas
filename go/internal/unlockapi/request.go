// +gobra

// Package unlockapi is the Authentik-gated browser unlock service. Caddy
// routes /unlock/api/* here only in the locked configuration, after
// forward-auth and a nas_admin group check; this package re-checks both.
package unlockapi

import (
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// Request contract constants.
const (
	// MaxBodyBytes fits the longest password in its largest encoding.
	MaxBodyBytes = secret.MaxLineRunes * utf8.UTFMax
	// BodyType is not a form type, so a cross-origin page cannot send it
	// without a preflight, which this service never answers.
	BodyType   = "application/octet-stream"
	AdminGroup = "nas_admin"
)

// AuthentikUser is the single forward-auth Remote-User value.
type AuthentikUser struct{ name string }

func (u AuthentikUser) String() string { return u.name }

// AdminSession can only be built by authorize, after the same-origin check
// and the nas_admin group check both passed.
type AdminSession struct{ user AuthentikUser }

// User is the authenticated Authentik user.
func (s AdminSession) User() AuthentikUser { return s.user }

// UnlockRequest is a validated body: the bytes of one bounded single-line
// password and nothing else.
type UnlockRequest struct{ password secret.KeePassPassword }

// Password hands the password to the activator.
// @ pure
// @ decreases
func (r UnlockRequest) Password() secret.KeePassPassword { return r.password }

// Destroy zeroises the password.
// @ requires r.Password().Inner().Mem()
// @ ensures r.Password().Inner().Mem() && r.Password().Inner().View() == seq[byte]{}
// @ decreases
func (r UnlockRequest) Destroy() { r.password.Destroy() }

// apiError is a rejected request with its HTTP status.
type apiError struct {
	status     int
	msg        string
	retryAfter int
}

// @ requires acc(e, _)
func (e *apiError) Error() string { return e.msg }

// @ ensures res != nil && acc(res) && res.status == status && res.retryAfter == 0
// @ decreases
func reject(status int, msg string) (res *apiError) { return &apiError{status: status, msg: msg} }

// sameOrigin requires the browser's Origin to name exactly this host. Browsers
// lowercase both values and omit the default port from both.
//
// @ requires acc(r, _)
// @ ensures acc(r, _)
// @ ensures res != nil ==> acc(res) && res.status == http.StatusForbidden
// @ ensures res == nil ==> nOrigins == 1 && r.Host != "" && origin == "https://"+r.Host
func sameOrigin(r *http.Request) (res *apiError /*@, ghost nOrigins int, ghost origin string @*/) {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || r.Host == "" || origins[0] != "https://"+r.Host {
		return reject(http.StatusForbidden, "Unlock requests must come from the unlock page.") /*@, len(origins), "" @*/
	}
	return nil /*@, len(origins), origins[0] @*/
}

/*@
// isMember holds when one of the first n items is exactly the admin group.
ghost
requires 0 <= n && n <= len(items)
decreases
pure func isMember(items seq[string], n int) bool {
	return exists j int :: { items[j] } 0 <= j && j < n && items[j] == AdminGroup
}
@*/

// GroupsIncludeAdmin reports whether one item of the list is exactly the
// admin group. Authentik joins group names with "|" and nothing else.
//
// @ ensures res == isMember(strings.SplitSpec(header, "|"), len(strings.SplitSpec(header, "|")))
// @ decreases
func GroupsIncludeAdmin(header string) (res bool) {
	items := strings.Split(header, "|")
	// @ invariant forall j int :: { &items[j] } 0 <= j && j < len(items) ==> acc(&items[j])
	// @ invariant len(items) == len(strings.SplitSpec(header, "|"))
	// @ invariant forall j int :: { &items[j] } 0 <= j && j < len(items) ==> items[j] == strings.SplitSpec(header, "|")[j]
	// @ invariant 0 <= i && i <= len(items)
	// @ invariant forall j int :: { strings.SplitSpec(header, "|")[j] } 0 <= j && j < i ==> strings.SplitSpec(header, "|")[j] != AdminGroup
	// @ decreases len(items) - i
	for i := 0; i < len(items); i++ {
		if items[i] == AdminGroup {
			// @ assert strings.SplitSpec(header, "|")[i] == AdminGroup
			return true
		}
	}
	return false
}

// @ requires acc(r, _)
// @ ensures err != nil ==> acc(err) && err.status == http.StatusForbidden
// @ ensures err == nil ==> sameOriginOK && nUsers == 1 && nGroups == 1 && groupsOK && res.user.name != ""
func authorize(r *http.Request) (res AdminSession, err *apiError /*@, ghost sameOriginOK bool, ghost nUsers int, ghost nGroups int, ghost groupsOK bool @*/) {
	if err /*@, n0, o0 @*/ := sameOrigin(r); err != nil {
		return AdminSession{}, err /*@, false, 0, 0, false @*/
	}
	users := r.Header.Values("Remote-User")
	groups := r.Header.Values("Remote-Groups")
	admin := len(users) == 1 && users[0] != "" && len(groups) == 1
	if admin {
		admin = GroupsIncludeAdmin(groups[0])
	}
	if !admin {
		return AdminSession{}, reject(http.StatusForbidden, "Unlocking requires an Authentik nas_admin session.") /*@, true, len(users), len(groups), admin @*/
	}
	return AdminSession{user: AuthentikUser{name: users[0]}}, nil /*@, true, len(users), len(groups), true @*/
}

// @ requires forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j])
// @ ensures forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j]) && b[j] == 0
// @ decreases
func zeroBytes(b []byte) {
	// @ invariant len(b) > 0 ==> 0 <= i0 && i0 <= len(b)
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j])
	// @ invariant len(b) > 0 ==> forall j int :: { &b[j] } 0 <= j && j < i0 ==> b[j] == 0
	// @ decreases len(b) - i0
	for i := range b /*@ with i0 @*/ {
		b[i] = 0
	}
}

// readUnlockRequest checks the declared length before it allocates or reads.
//
// @ requires acc(r, _) && r.Body != nil && session.user.name != ""
// @ ensures acc(r, _)
// @ ensures rerr != nil ==> acc(rerr)
// @ ensures rerr == nil ==> 0 < r.ContentLength && r.ContentLength <= MaxBodyBytes
// @ ensures rerr == nil ==> res.Password().Inner().Mem()
// @ ensures rerr == nil ==> !res.Password().Inner().HasControlSpec() && res.Password().Inner().RuneCountSpec() <= secret.MaxLineRunes
func readUnlockRequest(r *http.Request /*@, ghost session AdminSession @*/) (res UnlockRequest, rerr *apiError) {
	if r.Header.Get("Content-Type") != BodyType {
		return UnlockRequest{}, reject(http.StatusUnsupportedMediaType, "Unlock requests must contain only the password.")
	}
	// The length is negative for a chunked body and zero for a missing one.
	if r.ContentLength <= 0 {
		return UnlockRequest{}, reject(http.StatusLengthRequired, "Unlock requests require a Content-Length.")
	}
	if r.ContentLength > MaxBodyBytes {
		return UnlockRequest{}, reject(http.StatusRequestEntityTooLarge, "Unlock request is too large.")
	}
	body := make([]byte, int(r.ContentLength))
	if _, err := io.ReadFull(r.Body, body); err != nil {
		zeroBytes(body)
		return UnlockRequest{}, reject(http.StatusBadRequest, "Unlock request was truncated.")
	}
	return parseUnlockBody(body)
}

// parseUnlockBody moves body into a password and always zeroises it.
//
// @ requires forall j int :: { &body[j] } 0 <= j && j < len(body) ==> acc(&body[j])
// @ ensures forall j int :: { &body[j] } 0 <= j && j < len(body) ==> acc(&body[j]) && body[j] == 0
// @ ensures rerr != nil ==> acc(rerr)
// @ ensures rerr == nil ==> res.Password().Inner().Mem()
// @ ensures rerr == nil ==> !res.Password().Inner().HasControlSpec() && res.Password().Inner().RuneCountSpec() <= secret.MaxLineRunes
func parseUnlockBody(body []byte) (res UnlockRequest, rerr *apiError) {
	value := secret.FromBytes(body)
	if value.HasControl() {
		value.Destroy()
		return UnlockRequest{}, reject(http.StatusBadRequest, "The KeePass database password must be a single line without control characters.")
	}
	pw, err := secret.NewKeePassPassword(value)
	if err != nil {
		value.Destroy()
		return UnlockRequest{}, reject(http.StatusBadRequest, "Enter the KeePass database password.")
	}
	return UnlockRequest{password: pw}, nil
}
