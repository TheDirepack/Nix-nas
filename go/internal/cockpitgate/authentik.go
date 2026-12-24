package cockpitgate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/cockpitgaterule"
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
	// The token comes last. If the session or the account ends before, the last
	// request refuses the token.
	sessions, verdict := a.sessions(ctx, user)
	if verdict == Admin {
		verdict = cockpitgaterule.Both(verdict, a.administrator(ctx, user))
	}
	if verdict == Admin {
		verdict = cockpitgaterule.Both(verdict, a.token(ctx, user, token))
	}
	if verdict != Admin {
		return nil, verdict
	}
	return &Session{user: user, sessions: sessions}, Admin
}

// token asks for the user and the groups behind an access token.
func (a *Authentik) token(ctx context.Context, user, token string) Verdict {
	var claims struct {
		User   string   `json:"preferred_username"`
		Groups []string `json:"groups"`
	}
	status := a.get(ctx, "/application/o/userinfo/", func(h http.Header) { h.Set("Authorization", bearer+token) }, &claims)
	return cockpitgaterule.AccessToken(status, claims.User == user, cockpitgaterule.Member(claims.Groups, nascommon.AdminGroup))
}

// administrator asks whether the account is active and still an administrator.
func (a *Authentik) administrator(ctx context.Context, user string) Verdict {
	query := url.Values{"username": {user}, "is_active": {"true"}, "groups_by_name": {nascommon.AdminGroup}}
	var found struct {
		Results []struct {
			Username string `json:"username"`
		} `json:"results"`
	}
	answered := a.api(ctx, "core/users/", query, &found) && found.Results != nil
	return cockpitgaterule.Account(answered, len(found.Results), len(found.Results) > 0 && found.Results[0].Username == user)
}

// Recheck asks again about a session. The access token does not help here: it
// lasts one hour, and nothing renews it for an open connection.
func (a *Authentik) Recheck(ctx context.Context, s *Session) Verdict {
	verdict := a.administrator(ctx, s.user)
	if verdict != Admin {
		return verdict
	}
	current, answer := a.sessions(ctx, s.user)
	if answer == Unknown {
		return Unknown
	}
	now := time.Now()
	present, ended := make([]bool, 0, len(s.sessions)), make([]bool, 0, len(s.sessions))
	for id, expires := range s.sessions {
		renewed, ok := current[id]
		over := !expires.IsZero() && !now.Before(expires)
		present, ended = append(present, ok), append(ended, over)
		if ok {
			s.sessions[id] = renewed
		} else if over {
			delete(s.sessions, id)
		}
	}
	return cockpitgaterule.Both(verdict, cockpitgaterule.Sessions(present, ended))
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
