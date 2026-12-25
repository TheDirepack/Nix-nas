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

/*@
// OriginSpec holds for one Origin that names exactly this host.
ghost
decreases
pure func OriginSpec(host string, origins seq[string]) bool {
	return len(origins) == 1 && host != "" && origins[0] == "https://"+host
}

// SessionSpec holds for one nonempty user and one list of groups that has the
// admin group as an item.
ghost
decreases
pure func SessionSpec(users, groups seq[string]) bool {
	return len(users) == 1 && users[0] != "" && len(groups) == 1 &&
		isMember(strings.SplitSpec(groups[0], "|"), len(strings.SplitSpec(groups[0], "|")))
}
@*/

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

// sameOrigin requires the browser's Origin to name exactly this host. Browsers
// lowercase both values and omit the default port from both.
//
// @ preserves forall j int :: { &origins[j] } 0 <= j && j < len(origins) ==> acc(&origins[j], _)
// @ ensures res == OriginSpec(host, seq(origins))
// @ decreases
func sameOrigin(host string, origins []string) (res bool) {
	return len(origins) == 1 && host != "" && origins[0] == "https://"+host
}

// adminSession accepts the user and groups that forward-auth reports once each.
//
// @ preserves forall j int :: { &users[j] } 0 <= j && j < len(users) ==> acc(&users[j], _)
// @ preserves forall j int :: { &groups[j] } 0 <= j && j < len(groups) ==> acc(&groups[j], _)
// @ ensures ok == SessionSpec(seq(users), seq(groups))
// @ ensures ok ==> res.user.name == users[0]
// @ decreases
func adminSession(users, groups []string) (res AdminSession, ok bool) {
	if len(users) != 1 || users[0] == "" || len(groups) != 1 || !GroupsIncludeAdmin(groups[0]) {
		return AdminSession{}, false
	}
	return AdminSession{user: AuthentikUser{name: users[0]}}, true
}

// @ preserves acc(r, _)
// @ ensures err != nil ==> acc(err) && err.status == http.StatusForbidden
// @ ensures err == nil ==> OriginSpec(r.Host, origins) && SessionSpec(users, groups) && res.user.name == users[0]
func authorize(r *http.Request) (res AdminSession, err *apiError /*@, ghost origins, users, groups seq[string] @*/) {
	origin := r.Header.Values("Origin")
	user := r.Header.Values("Remote-User")
	group := r.Header.Values("Remote-Groups")
	// @ origins, users, groups = seq(origin), seq(user), seq(group)
	if !sameOrigin(r.Host, origin) {
		return AdminSession{}, reject(http.StatusForbidden, "Unlock requests must come from the unlock page.") /*@, origins, users, groups @*/
	}
	session, ok := adminSession(user, group)
	if !ok {
		return AdminSession{}, reject(http.StatusForbidden, "Unlocking requires an Authentik nas_admin session.") /*@, origins, users, groups @*/
	}
	return session, nil /*@, origins, users, groups @*/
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
