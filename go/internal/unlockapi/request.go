// +gobra

// Package unlockapi is the Authentik-gated browser unlock service. Caddy
// routes /unlock/api/* here only in the locked configuration, after
// forward-auth and a nas_admin group check; this package re-checks both.
package unlockapi

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// Request contract constants.
const (
	MaxBodyBytes = 8192
	AdminGroup   = "nas_admin"
)

// AuthentikUser is the single forward-auth Remote-User value.
type AuthentikUser struct{ name string }

func (u AuthentikUser) String() string { return u.name }

// AdminSession can only be built by authorize, after the same-origin check
// and the nas_admin group check both passed.
type AdminSession struct{ user AuthentikUser }

// User is the authenticated Authentik user.
func (s AdminSession) User() AuthentikUser { return s.user }

// UnlockRequest is a validated body: exactly one bounded single-line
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

var authorityPattern = regexp.MustCompile(`^([a-z0-9_.-]+|\[[0-9a-f:.]+\])(?::([0-9]+))?$`)

// @ requires acc(r, _)
// @ ensures acc(r, _)
// @ ensures res != nil ==> acc(res) && res.status == http.StatusForbidden
// @ ensures res == nil ==> nOrigins == 1 && r.Host != ""
// @ ensures res == nil && (gPort == "" || gPort == "443") ==> gOrigin == "https://"+gHost || gOrigin == "https://"+gHost+":443"
// @ ensures res == nil && gPort != "" && gPort != "443" ==> gOrigin == "https://"+gHost+":"+gPort
func sameOrigin(r *http.Request) (res *apiError /*@, ghost nOrigins int, ghost gOrigin string, ghost gHost string, ghost gPort string @*/) {
	denied := reject(http.StatusForbidden, "Unlock requests must come from the unlock page.")
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || r.Host == "" {
		return denied /*@, len(origins), "", "", "" @*/
	}
	m := authorityPattern.FindStringSubmatch(strings.ToLower(r.Host))
	if m == nil {
		return denied /*@, len(origins), "", "", "" @*/
	}
	// @ assume authorityPattern.NumSubexp() == 2
	hostname, port := m[1], m[2]
	expected := "https://" + hostname
	origin := strings.ToLower(origins[0])
	if port == "" || port == "443" {
		if origin == expected || origin == expected+":443" {
			return nil /*@, len(origins), origin, hostname, port @*/
		}
		return denied /*@, len(origins), origin, hostname, port @*/
	}
	if origin == expected+":"+port {
		return nil /*@, len(origins), origin, hostname, port @*/
	}
	return denied /*@, len(origins), origin, hostname, port @*/
}

// GroupsIncludeAdmin parses the forward-auth group list ("a|b" or "a, b").
// @ ensures res ==> forall j int :: { gItem[j] } 0 <= j && j < len(gItem) ==> gItem[j] != '|' && gItem[j] != ','
// @ ensures res ==> gTrimmed == AdminGroup
func GroupsIncludeAdmin(header string) (res bool /*@, ghost gItem string, ghost gTrimmed string @*/) {
	items := splitGroups(header)
	// @ invariant forall k int :: { &items[k] } 0 <= k && k < len(items) ==> acc(&items[k], _)
	// @ invariant forall k int :: { &items[k] } 0 <= k && k < len(items) ==> forall j int :: { items[k][j] } 0 <= j && j < len(items[k]) ==> items[k][j] != '|' && items[k][j] != ','
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed == AdminGroup {
			return true /*@, item, trimmed @*/
		}
	}
	return false /*@, "", "" @*/
}

// @ trusted
// @ ensures forall k int :: { &res[k] } 0 <= k && k < len(res) ==> acc(&res[k], _)
// @ ensures forall k int :: { &res[k] } 0 <= k && k < len(res) ==> forall j int :: { res[k][j] } 0 <= j && j < len(res[k]) ==> res[k][j] != '|' && res[k][j] != ','
// @ decreases _
func splitGroups(header string) (res []string) {
	return strings.FieldsFunc(header, func(r rune) bool { return r == '|' || r == ',' })
}

// @ requires acc(r, _)
// @ ensures err != nil ==> acc(err) && err.status == http.StatusForbidden
// @ ensures err == nil ==> sameOriginOK && nUsers == 1 && nGroups == 1 && groupsOK && res.user.name != ""
func authorize(r *http.Request) (res AdminSession, err *apiError /*@, ghost sameOriginOK bool, ghost nUsers int, ghost nGroups int, ghost groupsOK bool @*/) {
	if err /*@, n0, o0, h0, p0 @*/ := sameOrigin(r); err != nil {
		return AdminSession{}, err /*@, false, 0, 0, false @*/
	}
	users := r.Header.Values("Remote-User")
	groups := r.Header.Values("Remote-Groups")
	admin := len(users) == 1 && users[0] != "" && len(groups) == 1
	// @ ghost var gi string
	// @ ghost var gt string
	if admin {
		admin /*@, gi, gt @*/ = GroupsIncludeAdmin(groups[0])
	}
	if !admin {
		return AdminSession{}, reject(http.StatusForbidden, "Unlocking requires an Authentik nas_admin session.") /*@, true, len(users), len(groups), admin @*/
	}
	return AdminSession{user: AuthentikUser{name: users[0]}}, nil /*@, true, len(users), len(groups), true @*/
}

// @ ensures res ==> s != "" && forall j int :: 0 <= j && j < len(s) ==> '0' <= s[j] && s[j] <= '9'
// @ decreases
func isDigits(s string) (res bool) {
	if s == "" {
		return false
	}
	// @ invariant 0 <= i && i <= len(s)
	// @ invariant forall j int :: 0 <= j && j < i ==> '0' <= s[j] && s[j] <= '9'
	// @ decreases len(s) - i
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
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

// @ trusted
// @ preserves forall j int :: { &body[j] } 0 <= j && j < len(body) ==> acc(&body[j], 1/2)
// @ ensures err == nil ==> acc(res, _)
// @ decreases _
func decodeFields(body []byte) (res map[string]json.RawMessage, err error) {
	var fields map[string]json.RawMessage
	err = json.Unmarshal(body, &fields)
	return fields, err
}

// @ trusted
// @ ensures forall j int :: { &raw[j] } 0 <= j && j < len(raw) ==> acc(&raw[j], 1/32)
// @ decreases _
func rawField(fields map[string]json.RawMessage, name string) (raw json.RawMessage, ok bool) {
	raw, ok = fields[name]
	return raw, ok
}

// @ trusted
// @ decreases _
func zeroFields(fields map[string]json.RawMessage) {
	for _, v := range fields {
		zeroBytes(v)
	}
}

// readUnlockRequest enforces the body contract before reading more than
// Content-Length bytes, and never more than MaxBodyBytes.
// @ requires acc(r, _) && r.Body != nil && session.user.name != ""
// @ ensures acc(r, _)
// @ ensures rerr != nil ==> acc(rerr)
// @ ensures rerr == nil ==> res.Password().Inner().Mem()
// @ ensures rerr == nil ==> len(r.TransferEncoding) == 0
func readUnlockRequest(r *http.Request /*@, ghost session AdminSession @*/) (res UnlockRequest, rerr *apiError) {
	if len(r.TransferEncoding) > 0 || len(r.Header.Values("Transfer-Encoding")) > 0 {
		return UnlockRequest{}, reject(http.StatusBadRequest, "Transfer-Encoding is not supported.")
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	if ct != "application/json" {
		return UnlockRequest{}, reject(http.StatusUnsupportedMediaType, "Unlock requests must be JSON.")
	}
	lengths := r.Header.Values("Content-Length")
	if len(lengths) != 1 || !isDigits(strings.TrimSpace(lengths[0])) {
		return UnlockRequest{}, reject(http.StatusLengthRequired, "Unlock requests require one Content-Length header.")
	}
	if r.ContentLength > MaxBodyBytes || len(strings.TrimSpace(lengths[0])) > 6 {
		return UnlockRequest{}, reject(http.StatusRequestEntityTooLarge, "Unlock request is too large.")
	}
	// @ assume r.ContentLength >= 0
	// @ assert 0 <= r.ContentLength && r.ContentLength <= MaxBodyBytes
	body := make([]byte, int(r.ContentLength))
	// @ assert len(body) == int(r.ContentLength) && len(body) <= MaxBodyBytes
	defer zeroBytes(body)
	if _, err := io.ReadFull(r.Body, body); err != nil {
		return UnlockRequest{}, reject(http.StatusBadRequest, "Unlock request was truncated.")
	}
	return parseUnlockBody(body)
}

// @ requires forall j int :: { &body[j] } 0 <= j && j < len(body) ==> acc(&body[j])
// @ ensures forall j int :: { &body[j] } 0 <= j && j < len(body) ==> acc(&body[j])
// @ ensures rerr != nil ==> acc(rerr)
// @ ensures rerr == nil ==> res.Password().Inner().Mem()
// @ ensures rerr == nil ==> !res.Password().Inner().HasControlSpec() && res.Password().Inner().RuneCountSpec() <= secret.MaxLineRunes
func parseUnlockBody(body []byte) (res UnlockRequest, rerr *apiError) {
	if !utf8.Valid(body) {
		return UnlockRequest{}, reject(http.StatusBadRequest, "Unlock request is not valid JSON.")
	}
	fields, err := decodeFields(body)
	if err != nil {
		var probe /*@@@*/ any
		if json.Unmarshal(body, &probe) == nil {
			return UnlockRequest{}, reject(http.StatusBadRequest, "Unlock request must contain only the password.")
		}
		return UnlockRequest{}, reject(http.StatusBadRequest, "Unlock request is not valid JSON.")
	}
	raw, ok := rawField(fields, "password")
	defer zeroFields(fields)
	if !ok || len(fields) != 1 {
		return UnlockRequest{}, reject(http.StatusBadRequest, "Unlock request must contain only the password.")
	}
	enter := reject(http.StatusBadRequest, "Enter the KeePass database password.")
	if len(raw) == 0 || raw[0] != '"' {
		return UnlockRequest{}, enter
	}
	value, decodeErr := secret.UnquoteJSONString(raw)
	if decodeErr != nil {
		return UnlockRequest{}, reject(http.StatusBadRequest, "Unlock request is not valid JSON.")
	}
	switch {
	case value.Empty():
		return UnlockRequest{}, enter
	case value.RuneCount() > secret.MaxLineRunes:
		value.Destroy()
		return UnlockRequest{}, reject(http.StatusBadRequest, "The KeePass database password is too long.")
	case value.HasControl():
		value.Destroy()
		return UnlockRequest{}, reject(http.StatusBadRequest, "The KeePass database password must be a single line without control characters.")
	}
	pw, perr := secret.NewKeePassPassword(value)
	if perr != nil {
		value.Destroy()
		return UnlockRequest{}, enter
	}
	return UnlockRequest{password: pw}, nil
}
