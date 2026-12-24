package cockpitgate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identity"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

const (
	maxAnswer = 4 << 20
	maxPages  = 20
	bearer    = "Bearer "
)

// Authentik answers whether a sign-in may use the root session of Cockpit.
type Authentik struct {
	// URL is the address of Authentik without a slash at the end.
	URL string
	// TokenFile holds the API token of the appliance. It is read for every
	// check, because activation replaces it.
	TokenFile string
	// Timeout limits each request.
	Timeout time.Duration
}

// Session is a confirmed sign-in.
type Session struct {
	user string
	// sessions are the browser sessions that the user had at the sign-in, with
	// the end of each. One of them carries this sign-in. Authentik does not
	// say which one, so every sign-out of the user counts.
	sessions map[string]time.Time
}

// Admit asks whether the access token of user belongs to a live session of an
// administrator. The headers of forward-auth do not prove that: the outpost
// repeats the groups from the time of the sign-in, and can miss a sign-out.
func (a *Authentik) Admit(ctx context.Context, user, token string) (*Session, Verdict) {
	// The list comes first. If the session ends between the two requests, the
	// second one refuses the token.
	sessions, verdict := a.sessions(ctx, user)
	if verdict != Admin {
		return nil, verdict
	}
	var claims struct {
		User   string   `json:"preferred_username"`
		Groups []string `json:"groups"`
	}
	switch status := a.get(ctx, "/application/o/userinfo/", func(h http.Header) { h.Set("Authorization", bearer+token) }, &claims); {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return nil, Refused
	case status != http.StatusOK:
		return nil, Unknown
	case claims.User != user || !slices.Contains(claims.Groups, nascommon.AdminGroup):
		return nil, Refused
	}
	return &Session{user: user, sessions: sessions}, Admin
}

// Recheck asks again about a session. The access token does not help here: it
// lasts one hour, and nothing renews it for an open connection.
func (a *Authentik) Recheck(ctx context.Context, s *Session) Verdict {
	query := url.Values{"username": {s.user}, "is_active": {"true"}, "groups_by_name": {nascommon.AdminGroup}}
	var administrators struct {
		Results []struct {
			Username string `json:"username"`
		} `json:"results"`
	}
	if !a.api(ctx, "core/users/", query, &administrators) || administrators.Results == nil {
		return Unknown
	}
	if len(administrators.Results) != 1 || administrators.Results[0].Username != s.user {
		return Refused
	}
	current, verdict := a.sessions(ctx, s.user)
	if verdict == Unknown {
		return Unknown
	}
	for id, expires := range s.sessions {
		if now, ok := current[id]; ok {
			s.sessions[id] = now
		} else if expires.IsZero() || time.Now().Before(expires) {
			// It went before its time: a sign-out.
			return Refused
		} else {
			delete(s.sessions, id)
		}
	}
	if len(s.sessions) == 0 {
		return Refused
	}
	return Admin
}

// sessions lists the browser sessions of a user. Refused means that there are
// none.
func (a *Authentik) sessions(ctx context.Context, user string) (map[string]time.Time, Verdict) {
	found := map[string]time.Time{}
	for page := 1; page <= maxPages; page++ {
		query := url.Values{"user__username": {user}, "ordering": {"uuid"}, "page_size": {"100"}, "page": {strconv.Itoa(page)}}
		var answer struct {
			Results []struct {
				ID      string    `json:"uuid"`
				Expires time.Time `json:"expires"`
			} `json:"results"`
			Pagination struct {
				Next int `json:"next"`
			} `json:"pagination"`
		}
		if !a.api(ctx, "core/authenticated_sessions/", query, &answer) || answer.Results == nil {
			return nil, Unknown
		}
		for _, session := range answer.Results {
			if session.ID == "" {
				return nil, Unknown
			}
			found[session.ID] = session.Expires
		}
		if answer.Pagination.Next <= page {
			if len(found) == 0 {
				return nil, Refused
			}
			return found, Admin
		}
	}
	return nil, Unknown
}

// api reads from the API with the token of the appliance. A refusal concerns
// that token and says nothing about the user.
func (a *Authentik) api(ctx context.Context, path string, query url.Values, into any) bool {
	token, err := identity.ReadTokenFile(a.TokenFile, "API")
	if err != nil {
		return false
	}
	defer secret.DestroyAll(token)
	return a.get(ctx, "/api/v3/"+path+"?"+query.Encode(), func(h http.Header) {
		token.SetHeader(h, "Authorization", bearer)
	}, into) == http.StatusOK
}

// The client of package identity repeats requests for longer than a check may
// take. This one sends each request once, and never sends a token to a proxy or
// to the target of a redirect.
var client = &http.Client{
	Transport:     &http.Transport{},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// get returns the status, or 0 without a usable answer.
func (a *Authentik) get(ctx context.Context, path string, authorize func(http.Header), into any) int {
	ctx, cancel := context.WithTimeout(ctx, a.Timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL+path, nil)
	if err != nil {
		return 0
	}
	authorize(request.Header)
	response, err := client.Do(request)
	if err != nil {
		return 0
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusOK {
		if err := json.NewDecoder(io.LimitReader(response.Body, maxAnswer)).Decode(into); err != nil {
			return 0
		}
	}
	return response.StatusCode
}
