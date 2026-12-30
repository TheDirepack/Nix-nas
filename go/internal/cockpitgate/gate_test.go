package cockpitgate

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

const (
	interval       = 20 * time.Millisecond
	applianceToken = "0123456789abcdef0123456789abcdef01234567"
)

// idp stands for Authentik. The user is an administrator with two sessions.
type idp struct {
	mu       sync.Mutex
	down     bool
	revoked  bool
	groups   []string
	inactive bool
	// holder is the user of the access token, and tokenDown breaks only its check.
	holder    string
	tokenDown bool
	sessions  map[string]string
}

func (a *idp) set(change func(*idp)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change(a)
}

func (a *idp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.down {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	query := r.URL.Query()
	admin := !a.inactive && slices.Contains(a.groups, "nas_admin")
	var answer any
	switch login := r.Header.Get("Authorization"); r.URL.Path {
	case "/application/o/userinfo/":
		if a.tokenDown {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if login != "Bearer token" || a.revoked {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		answer = map[string]any{"preferred_username": a.holder, "groups": a.groups}
	case "/api/v3/core/users/":
		results := []any{}
		if admin && login == "Bearer "+applianceToken && query.Get("username") == "ada" && query.Get("is_active") == "true" && query.Get("groups_by_name") == "nas_admin" {
			results = append(results, map[string]any{"username": "ada"})
		}
		answer = map[string]any{"results": results}
	case "/api/v3/core/authenticated_sessions/":
		// One session on each page.
		ids := slices.Sorted(maps.Keys(a.sessions))
		page, _ := strconv.Atoi(query.Get("page"))
		results, next := []any{}, 0
		if login == "Bearer "+applianceToken && query.Get("user__username") == "ada" && page <= len(ids) {
			results = append(results, map[string]any{"uuid": ids[page-1], "expires": a.sessions[ids[page-1]]})
			if page < len(ids) {
				next = page + 1
			}
		}
		answer = map[string]any{"results": results, "pagination": map[string]any{"next": next}}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
	_ = json.NewEncoder(w).Encode(answer)
}

// start runs an echo service behind a gate and returns the address of the gate.
func start(t *testing.T, grace time.Duration) (*idp, string) {
	t.Helper()
	return startWith(t, grace, t.TempDir())
}

func startWith(t *testing.T, grace time.Duration, signIns string) (*idp, string) {
	t.Helper()
	later := time.Now().Add(time.Hour).Format(time.RFC3339)
	authentik := &idp{holder: "ada", groups: []string{"family", "nas_admin"}, sessions: map[string]string{"laptop": later, "phone": later}}
	idpServer := httptest.NewServer(authentik)
	t.Cleanup(idpServer.Close)

	// The name of a test would make the path too long for a socket.
	root, err := os.MkdirTemp("", "gate")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	tokenFile := filepath.Join(root, "api-token")
	if err := os.WriteFile(tokenFile, []byte(applianceToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "ws.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	cockpit := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(TokenHeader) != "" || r.Host != "nas.test" || r.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("cockpit received host %q and headers %v", r.Host, r.Header)
		}
		if r.Header.Get("Upgrade") == "" {
			_, _ = io.WriteString(w, "page")
			return
		}
		connection, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer connection.Close()
		_, _ = io.WriteString(connection, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_, _ = io.Copy(connection, stream)
	})}
	go func() { _ = cockpit.Serve(listener) }()
	t.Cleanup(func() { _ = cockpit.Close() })

	gate := httptest.NewServer(New(Options{
		Authentik: Authentik{URL: idpServer.URL, TokenFile: tokenFile, Timeout: time.Second},
		Socket:    socket,
		Interval:  interval,
		Grace:     grace,
		SignIns:   signIns,
	}))
	t.Cleanup(gate.Close)
	return authentik, gate.Listener.Addr().String()
}

func request(t *testing.T, address, token, upgrade string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	path := "/cockpit/socket"
	if upgrade == askSignIn {
		path, upgrade = signInPath, ""
	}
	head := "GET " + path + " HTTP/1.1\r\nHost: nas.test\r\nX-Forwarded-Proto: https\r\n" + upgrade
	if token != "" {
		head += UserHeader + ": ada\r\n" + TokenHeader + ": " + token + "\r\n"
	}
	_, _ = io.WriteString(connection, head+"\r\n")
	reader := bufio.NewReader(connection)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	return connection, reader, response
}

// askSignIn asks for the ID of the sign-in instead of a page.
const askSignIn = "sign-in"

const upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n"

// echo reports whether the connection still reaches Cockpit.
func echo(connection net.Conn, reader *bufio.Reader) bool {
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(connection, "ping\n"); err != nil {
		return false
	}
	line, err := reader.ReadString('\n')
	return err == nil && line == "ping\n"
}

func TestAnOpenConnectionEndsWithTheRightToIt(t *testing.T) {
	for name, change := range map[string]func(*idp){
		// Authentik also deletes the access token then.
		"end of a session":       func(a *idp) { a.sessions["laptop"] = time.Now().Add(-time.Second).Format(time.RFC3339) },
		"sign-out":               func(a *idp) { delete(a.sessions, "laptop"); a.revoked = true },
		"disabled account":       func(a *idp) { a.inactive, a.revoked = true, true },
		"removed from the group": func(a *idp) { a.groups = []string{"family", "nas_administrators"} },
		"Authentik stays away":   func(a *idp) { a.down = true },
	} {
		t.Run(name, func(t *testing.T) {
			authentik, address := start(t, 6*interval)
			connection, reader, response := request(t, address, "token", upgrade)
			if response.StatusCode != http.StatusSwitchingProtocols || !echo(connection, reader) {
				t.Fatalf("no connection: %s", response.Status)
			}
			// The access token expires long before the session does.
			authentik.set(func(a *idp) { a.revoked = true })
			time.Sleep(4 * interval)
			if !echo(connection, reader) {
				t.Fatal("a valid session was closed")
			}
			authentik.set(change)
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatalf("the connection was not closed: %v", err)
			}
			if _, _, again := request(t, address, "token", upgrade); again.StatusCode != http.StatusForbidden {
				t.Fatalf("a new connection got %s", again.Status)
			}
		})
	}
}

func TestASessionThatWasOverBeforeDoesNotCount(t *testing.T) {
	authentik, address := start(t, time.Hour)
	authentik.set(func(a *idp) { a.sessions["old"] = time.Now().Add(-time.Second).Format(time.RFC3339) })
	connection, reader, _ := request(t, address, "token", upgrade)
	authentik.set(func(a *idp) { delete(a.sessions, "old") })
	time.Sleep(4 * interval)
	if !echo(connection, reader) {
		t.Fatal("the connection was closed")
	}
}

func TestARestartOfAuthentikKeepsTheConnection(t *testing.T) {
	authentik, address := start(t, time.Hour)
	connection, reader, _ := request(t, address, "token", upgrade)
	authentik.set(func(a *idp) { a.down = true })
	time.Sleep(5 * interval)
	if !echo(connection, reader) {
		t.Fatal("the outage closed the connection")
	}
	// Someone without a confirmed sign-in does not get in meanwhile.
	if _, _, other := request(t, address, "other", ""); other.StatusCode != http.StatusForbidden {
		t.Fatalf("got %s", other.Status)
	}
}

func TestOnlyAConfirmedAdministratorIsForwarded(t *testing.T) {
	_, address := start(t, time.Hour)
	_, _, response := request(t, address, "token", "")
	if body, _ := io.ReadAll(response.Body); response.StatusCode != http.StatusOK || string(body) != "page" {
		t.Fatalf("%s %q", response.Status, body)
	}
	for _, token := range []string{"", "forged"} {
		if _, _, response := request(t, address, token, ""); response.StatusCode != http.StatusForbidden {
			t.Errorf("token %q: %s", token, response.Status)
		}
	}
	for name, change := range map[string]func(*idp){
		"another group": func(a *idp) { a.groups = []string{"nas_admin|x", "NAS_ADMIN"} },
		"disabled":      func(a *idp) { a.inactive = true },
		"no session":    func(a *idp) { a.sessions = nil },
		"other token":   func(a *idp) { a.holder = "bob" },
		"token unknown": func(a *idp) { a.tokenDown = true },
		"down":          func(a *idp) { a.down = true },
	} {
		authentik, address := start(t, time.Hour)
		authentik.set(change)
		if _, _, response := request(t, address, "token", ""); response.StatusCode != http.StatusForbidden {
			t.Errorf("%s: got %s", name, response.Status)
		}
	}
}

func TestTheAuditLogKnowsWhoIsSignedIn(t *testing.T) {
	signIns := t.TempDir()
	authentik, address := startWith(t, time.Hour, signIns)
	connection, reader, _ := request(t, address, "token", upgrade)
	_, _, response := request(t, address, "token", askSignIn)
	id, _ := io.ReadAll(response.Body)
	if user, err := os.ReadFile(filepath.Join(signIns, string(id))); len(id) != 32 || err != nil || string(user) != "ada" {
		t.Fatalf("%q %q %v", id, user, err)
	}
	if _, _, forged := request(t, address, "forged", askSignIn); forged.StatusCode != http.StatusForbidden {
		t.Fatalf("a forged token got %s", forged.Status)
	}
	time.Sleep(4 * interval)
	if !echo(connection, reader) {
		t.Fatal("the connection was closed")
	}
	authentik.set(func(a *idp) { a.inactive = true })
	_, _ = reader.ReadByte()
	time.Sleep(4 * interval)
	if left, err := os.ReadDir(signIns); err != nil || len(left) != 0 {
		t.Fatalf("the sign-in is still known: %v %v", left, err)
	}
}

// A directory without the read permission takes files but cannot be synced.
func TestAnUnsyncedSignInIsRemovedAtItsEnd(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	signIns := t.TempDir()
	if err := os.Chmod(signIns, 0o300); err != nil { // #nosec G302 -- a directory needs search permission
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(signIns, 0o700) }) // #nosec G302 -- a directory needs search permission
	gate, entry := &Gate{options: Options{SignIns: signIns}}, &signIn{user: "ada"}
	gate.publish(entry, true)
	path := filepath.Join(signIns, entry.id)
	if user, err := os.ReadFile(path); entry.id == "" || err != nil || string(user) != "ada" {
		t.Fatalf("%q %q %v", entry.id, user, err)
	}
	gate.publish(entry, false)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the sign-in is still known: %v", err)
	}
}

func TestAnAnswerThatIsNoAnswerIsUnknown(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "api-token")
	if err := os.WriteFile(tokenFile, []byte(applianceToken), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, handler := range map[string]http.HandlerFunc{
		"redirect":                       func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/x", http.StatusFound) },
		"no results":                     func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) },
		"no JSON":                        func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `<html>`) },
		"token of the appliance refused": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
		"endless pages": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"results":[{"uuid":"a"}],"pagination":{"next":1000}}`)
		},
	} {
		server := httptest.NewServer(handler)
		authentik := &Authentik{URL: server.URL, TokenFile: tokenFile, Timeout: time.Second}
		if _, verdict := authentik.Admit(context.Background(), "ada", "token"); verdict != Unknown {
			t.Errorf("%s: %v", name, verdict)
		}
		server.Close()
		if verdict := authentik.Recheck(context.Background(), &Session{user: "ada"}); verdict != Unknown {
			t.Errorf("%s after the stop: %v", name, verdict)
		}
	}
	missing := &Authentik{URL: "http://127.0.0.1:1", TokenFile: tokenFile + "x", Timeout: time.Second}
	if verdict := missing.Recheck(context.Background(), &Session{user: "ada"}); verdict != Unknown {
		t.Errorf("without a token file: %v", verdict)
	}
}
