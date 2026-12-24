// Package cockpitgate stands between Caddy and the shared root session of
// Cockpit. Caddy checks a user when a connection opens; the gate checks again
// for as long as the connection is open, and ends it when Authentik no longer
// accepts the sign-in or the user is no administrator any more.
package cockpitgate

import (
	"context"
	"crypto/sha256"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"
)

// Caddy sets these headers from the answer of forward-auth, and removes what a
// client sends under their names.
const (
	UserHeader  = "X-Authentik-Username"
	TokenHeader = "X-Authentik-Jwt" // #nosec G101 -- a header name, not a credential
)

// Verdict is an answer of Authentik about one sign-in.
type Verdict = identityrule.CockpitVerdict

const (
	Unknown = identityrule.CockpitUnknown
	Admin   = identityrule.CockpitAdmin
	Refused = identityrule.CockpitRefused
)

// Options are the settings of a Gate.
type Options struct {
	Authentik Authentik
	// Socket is the listener of cockpit-ws.
	Socket string
	// Interval is the time between two checks of an open connection.
	Interval time.Duration
	// Grace is how long the last good answer counts while Authentik gives
	// none, so that a restart of Authentik does not end a root session.
	Grace time.Duration
}

// Gate is the HTTP handler in front of cockpit-ws.
type Gate struct {
	options Options
	proxy   *httputil.ReverseProxy

	mu      sync.Mutex
	signIns map[[sha256.Size]byte]*signIn
}

// signIn holds what is known about one access token.
type signIn struct {
	key         [sha256.Size]byte
	user, token string
	// requests counts the requests that hold this value; Gate.mu guards it.
	requests int

	mu       sync.Mutex
	checked  time.Time
	admitted time.Time
	// session is nil while the sign-in may not use Cockpit.
	session *Session
}

// New returns a Gate.
func New(options Options) *Gate {
	dialer := &net.Dialer{}
	g := &Gate{options: options, signIns: map[[sha256.Size]byte]*signIn{}}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: "cockpit"})
			r.Out.Host = r.In.Host
			// Rewrite drops these headers. Caddy has set them, and Cockpit
			// compares them with the origin of the page.
			for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if values, ok := r.In.Header[name]; ok {
					r.Out.Header[name] = values
				}
			}
			r.Out.Header.Del(TokenHeader)
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", options.Socket)
			},
			DisableCompression: true,
		},
		// Cockpit streams the output of programs over plain HTTP as well.
		FlushInterval: -1,
	}
	return g
}

// ServeHTTP forwards a request for as long as its sign-in stays valid. Ending
// the context of the request also closes an upgraded connection.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user, token := r.Header.Get(UserHeader), r.Header.Get(TokenHeader)
	if user == "" || token == "" {
		http.Error(w, "This address needs a sign-in.", http.StatusForbidden)
		return
	}
	entry := g.hold(user, token)
	defer g.release(entry)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	if !g.valid(ctx, entry) {
		http.Error(w, "Authentik does not confirm this administrator session. Sign out, sign in again and reload the page.", http.StatusForbidden)
		return
	}
	go func() {
		ticker := time.NewTicker(g.options.Interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if !g.valid(ctx, entry) {
				cancel()
				return
			}
		}
	}()
	g.proxy.ServeHTTP(w, r.WithContext(ctx))
}

func (g *Gate) hold(user, token string) *signIn {
	key := sha256.Sum256([]byte(user + "\x00" + token))
	g.mu.Lock()
	defer g.mu.Unlock()
	entry := g.signIns[key]
	if entry == nil {
		entry = &signIn{key: key, user: user, token: token}
		g.signIns[key] = entry
	}
	entry.requests++
	return entry
}

// release keeps the entry for one more interval, so that the files of a page do
// not each cost a check.
func (g *Gate) release(entry *signIn) {
	g.mu.Lock()
	entry.requests--
	g.mu.Unlock()
	time.AfterFunc(g.options.Interval, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if entry.requests == 0 && g.signIns[entry.key] == entry {
			delete(g.signIns, entry.key)
		}
	})
}

// valid reports whether the sign-in may use Cockpit now. The requests of one
// sign-in share an answer that is at most half an interval old.
func (g *Gate) valid(ctx context.Context, entry *signIn) bool {
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if !entry.checked.IsZero() && time.Since(entry.checked) < g.options.Interval/2 {
		return entry.session != nil
	}
	var verdict Verdict
	session := entry.session
	if session == nil {
		session, verdict = g.options.Authentik.Admit(ctx, entry.user, entry.token)
	} else {
		verdict = g.options.Authentik.Recheck(ctx, session)
	}
	if ctx.Err() != nil {
		// The client left while the check ran. This says nothing about the
		// sign-in, which other requests share.
		return false
	}
	now := time.Now()
	allowed, settled := identityrule.DecideCockpit(entry.session != nil, verdict, int64(now.Sub(entry.admitted)), int64(g.options.Grace))
	if settled {
		entry.checked = now
	}
	if verdict == Admin {
		entry.admitted = now
	}
	entry.session = nil
	if allowed {
		entry.session = session
	}
	return allowed
}
