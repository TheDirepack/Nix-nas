package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
)

const testToken = "secret-token-0123456789"

var (
	testEndpoint = endpoint("http://127.0.0.1:1021/identity")
	testAuth     = credential{header: "Authorization", scheme: "Bearer ", token: apiToken(testToken)}
)

type roundTripFunc func(*http.Request) (*http.Response, error)

// isAmbiguous reports whether err marks an uncertain mutation outcome.
func isAmbiguous(err error) bool {
	var target *SyncError
	return errors.As(err, &target) && target.Ambiguous
}

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func doerWith(transport http.RoundTripper) *httpDoer {
	doer := newHTTPDoer()
	doer.client.Transport = transport
	return doer
}

func reply(status int, body string, headers ...string) *http.Response {
	response := &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
	for i := 0; i+1 < len(headers); i += 2 {
		response.Header.Set(headers[i], headers[i+1])
	}
	return response
}

func TestEndpointLabelAndErrorPayloadRedaction(t *testing.T) {
	if got := endpointLabel("https://user:pw@example.test/a?token=secret#x"); got != "https://example.test/a" {
		t.Fatalf("label = %q", got)
	}
	payload := `{"token": "secret", "nested": {"password": "pw"}, "value": "ok", "api_key": "k", "list": [1,2,3,4,5,6,7,8,9,10,11,12]}`
	rendered := sanitizeErrorPayload([]byte(payload))
	for _, leaked := range []string{"secret", `"pw"`, `"k"`} {
		if strings.Contains(rendered, leaked) {
			t.Errorf("rendered payload leaks %q: %s", leaked, rendered)
		}
	}
	if !strings.Contains(rendered, "[redacted]") || !strings.Contains(rendered, `"value":"ok"`) || strings.Contains(rendered, "11") {
		t.Errorf("rendered = %s", rendered)
	}
	for _, field := range []string{
		"authorization", "Cookie", "cookies", "passwd", "credential", "credentials", "Proxy-Authorization", "peer.credentials", "setCookie",
		// Names of credentials that only an upstream uses.
		"key", "signing_key", "tokenValue", "client_secret_hash", "password2",
	} {
		payload, _ := json.Marshal(map[string]any{"outer": []any{map[string]any{field: "leaked"}}})
		if got := sanitizeErrorPayload(payload); strings.Contains(got, "leaked") || !strings.Contains(got, naslog.Redacted) {
			t.Errorf("%s: %s", field, got)
		}
	}
	if sanitizeErrorPayload([]byte("not-json")) != "non-JSON response" {
		t.Error("non-JSON payload not reported")
	}
	long := sanitizeErrorPayload([]byte(`{"a": "` + strings.Repeat("x", 600) + `"}`))
	if len([]rune(long)) > 500 || strings.Count(long, "x") != 120 {
		t.Errorf("long payload not bounded: %d runes, %d x", len([]rune(long)), strings.Count(long, "x"))
	}
}

func TestRetryDelayHonorsBoundedRetryAfterAndFallsBack(t *testing.T) {
	if got := retryDelay(1, "10"); got != 5*time.Second {
		t.Errorf("capped delay = %v", got)
	}
	if got := retryDelay(1, "0"); got != 250*time.Millisecond {
		t.Errorf("floored delay = %v", got)
	}
	for attempt, base := range map[int]time.Duration{1: 250 * time.Millisecond, 2: 500 * time.Millisecond, 3: time.Second, 9: 2 * time.Second, 65: 2 * time.Second, 1 << 40: 2 * time.Second} {
		got := retryDelay(attempt, "bad")
		if got < base || got > base+base/4+time.Millisecond && got > base+250*time.Millisecond {
			t.Errorf("attempt %d delay %v outside [%v, %v]", attempt, got, base, base+base/4)
		}
	}
}

func TestHTTPJSONSuccessEmptyAndInvalidJSON(t *testing.T) {
	var seen *http.Request
	doer := doerWith(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seen = r
		switch r.URL.Path {
		case "/identity/empty":
			return reply(200, ""), nil
		case "/identity/invalid":
			return reply(200, "{"), nil
		}
		return reply(200, `{"ok":true}`), nil
	}))
	value, err := doer.JSON(testEndpoint, "/api", "GET", nil, credential{header: "X-Test", scheme: "Bearer ", token: apiToken(testToken)})
	noError(t, err)
	if string(value) != `{"ok":true}` {
		t.Fatalf("value = %s", value)
	}
	if seen.Header.Get("X-Test") != "Bearer "+testToken || seen.Header.Get("Accept") != "application/json" {
		t.Fatalf("headers = %v", seen.Header)
	}
	if doer.client.Timeout != 30*time.Second {
		t.Fatalf("timeout = %v", doer.client.Timeout)
	}
	value, err = doer.JSON(testEndpoint, "/empty", "GET", nil, testAuth)
	if err != nil || value != nil {
		t.Fatalf("empty = %v, %v", value, err)
	}
	_, err = doer.JSON(testEndpoint, "/invalid", "GET", nil, testAuth)
	wantError(t, err, "invalid JSON")
}

func TestHTTPJSONSendsJSONBodiesWithContentType(t *testing.T) {
	var contentType, body string
	doer := doerWith(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		contentType = r.Header.Get("Content-Type")
		data, _ := io.ReadAll(r.Body)
		body = string(data)
		return reply(204, ""), nil
	}))
	_, err := doer.JSON(testEndpoint, "/api", "POST", map[string]string{"a": "<b>"}, testAuth)
	noError(t, err)
	if contentType != "application/json" || body != `{"a":"\u003cb\u003e"}` {
		t.Fatalf("content type %q body %q", contentType, body)
	}
}

func TestHTTPJSONRetriesTransientReadsButNotWrites(t *testing.T) {
	record := noSleep(t)
	var attempts int
	doer := doerWith(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		attempts++
		if attempts == 1 {
			return reply(503, "{}", "Retry-After", "0"), nil
		}
		return reply(200, `{"ok":true}`), nil
	}))
	value, err := doer.JSON(testEndpoint, "/api", "GET", nil, testAuth)
	noError(t, err)
	if string(value) != `{"ok":true}` {
		t.Fatalf("value = %s", value)
	}
	if attempts != 2 || len(record.durations) != 1 || record.durations[0] != 250*time.Millisecond {
		t.Fatalf("attempts=%d sleeps=%v", attempts, record.durations)
	}

	attempts = 0
	denied := doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) { attempts++; return reply(503, "{}"), nil }))
	_, err = denied.JSON(testEndpoint, "/api", "POST", map[string]int{"x": 1}, testAuth)
	wantError(t, err, "HTTP 503")
	if attempts != 1 || !isAmbiguous(err) {
		t.Fatalf("attempts=%d ambiguous=%v", attempts, isAmbiguous(err))
	}
}

func TestHTTPJSONClassifiesStatusesForMutations(t *testing.T) {
	noSleep(t)
	for status, ambiguous := range map[int]bool{100: true, 302: true, 304: true, 400: false, 401: false, 404: false, 408: true, 429: false, 500: true, 502: true, 599: true} {
		doer := doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) { return reply(status, "{}"), nil }))
		_, err := doer.JSON(testEndpoint, "/api", "PATCH", struct{}{}, testAuth)
		wantError(t, err, fmt.Sprintf("HTTP %d", status))
		if isAmbiguous(err) != ambiguous {
			t.Errorf("status %d ambiguous=%v", status, isAmbiguous(err))
		}
		if !IsSyncError(err) {
			t.Errorf("status %d not a SyncError", status)
		}
	}
}

func TestHTTPJSONRetriesTransportErrorsAndReportsUnreachable(t *testing.T) {
	noSleep(t)
	attempts := 0
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	doer := doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) { attempts++; return nil, refused }))
	_, err := doer.JSON(testEndpoint, "/api", "GET", nil, testAuth)
	wantError(t, err, "Unable to reach upstream")
	if attempts != 3 {
		t.Fatalf("attempts = %d", attempts)
	}
}

func TestAbortedMutationIsAmbiguousWithoutADuplicateRetry(t *testing.T) {
	attempts := 0
	doer := doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		return nil, &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNABORTED)}
	}))
	_, err := doer.JSON(testEndpoint, "/api", "POST", map[string]string{"action": "create"}, testAuth)
	if !isAmbiguous(err) || attempts != 1 {
		t.Fatalf("err=%v attempts=%d", err, attempts)
	}
}

func TestAbortedReadRetriesWithoutBecomingAnAmbiguousMutation(t *testing.T) {
	noSleep(t)
	attempts := 0
	doer := doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		return nil, &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNABORTED)}
	}))
	_, err := doer.JSON(testEndpoint, "/api", "GET", nil, testAuth)
	wantError(t, err, "Upstream request failed")
	if isAmbiguous(err) || attempts != 3 {
		t.Fatalf("err=%v attempts=%d", err, attempts)
	}
}

func TestTransportTimeoutsAreAmbiguousButRefusalsAreDefinitive(t *testing.T) {
	timeout := doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, contextDeadline{} }))
	_, err := timeout.JSON(testEndpoint, "/api", "POST", struct{}{}, testAuth)
	if !isAmbiguous(err) {
		t.Fatalf("timeout not ambiguous: %v", err)
	}
	refused := doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	}))
	_, err = refused.JSON(testEndpoint, "/api", "POST", struct{}{}, testAuth)
	if err == nil || isAmbiguous(err) || !IsSyncError(err) {
		t.Fatalf("refusal = %v", err)
	}
	dns := doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "authentik.invalid"}}
	}))
	_, err = dns.JSON(testEndpoint, "/api", "POST", struct{}{}, testAuth)
	if err == nil || isAmbiguous(err) {
		t.Fatalf("name resolution failure = %v", err)
	}
}

type contextDeadline struct{}

func (contextDeadline) Error() string   { return "i/o timeout" }
func (contextDeadline) Timeout() bool   { return true }
func (contextDeadline) Temporary() bool { return true }

func TestHTTPJSONBoundsResponseSizeAndRefusesRedirects(t *testing.T) {
	noSleep(t)
	big := doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return reply(200, strings.Repeat("x", maxResponseBytes+1)), nil
	}))
	if _, err := big.JSON(testEndpoint, "/api", "GET", nil, testAuth); err == nil {
		t.Fatal("oversized response accepted")
	}

	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		t.Error("redirect was followed with credentials")
	}))
	defer server.Close()
	_, err := newHTTPDoer().JSON(endpoint(server.URL), "/start", "POST", struct{}{}, testAuth)
	wantError(t, err, "HTTP 302")
	if hits.Load() != 1 {
		t.Fatalf("hits = %d", hits.Load())
	}
}

func TestAuthentikTokenFileValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	writeFile(t, path, testToken+"\n")
	token, err := ReadTokenFile(path, "runtime API")
	noError(t, err)
	if secretText(token) != testToken {
		t.Fatal("the token changed")
	}
	for _, rendered := range []string{fmt.Sprint(token), fmt.Sprintf("%v %+v %#v", token, token, token)} {
		if strings.Contains(rendered, testToken) {
			t.Errorf("token leaked through formatting: %s", rendered)
		}
	}
	encoded, _ := json.Marshal(map[string]any{"t": token})
	if strings.Contains(string(encoded), testToken) {
		t.Errorf("token leaked through JSON: %s", encoded)
	}
	writeFile(t, path, "")
	_, err = ReadTokenFile(path, "runtime API")
	wantError(t, err, "empty or malformed")
	writeFile(t, path, strings.Repeat("a", 4097))
	_, err = ReadTokenFile(path, "bootstrap")
	wantError(t, err, "bootstrap token is empty or malformed")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	_, err = ReadTokenFile(path, "runtime API")
	wantError(t, err, "token is missing")
	_, err = ReadTokenFile(dir, "runtime API")
	if err == nil {
		t.Fatal("directory accepted as token file")
	}
	writeFile(t, path, testToken+"\xff")
	if _, err = ReadTokenFile(path, "runtime API"); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	writeFile(t, path, "two words that are long enough")
	if _, err = ReadTokenFile(path, "runtime API"); err == nil {
		t.Fatal("a token with whitespace inside accepted")
	}
}

func TestDialFailureClassification(t *testing.T) {
	if dialFailure(errors.New("boom")) {
		t.Error("generic error classified as dial failure")
	}
	if dialFailure(&net.OpError{Op: "read", Err: syscall.ECONNREFUSED}) {
		t.Error("a failure after connecting classified as dial failure")
	}
	if !dialFailure(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}) {
		t.Error("refusal/unreachable not classified as dial failure")
	}
}

func authentikServer(t *testing.T, handler http.HandlerFunc) *AuthentikClient {
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return NewAuthentikClient(endpoint(server.URL+"/identity"), apiToken(testToken))
}

func TestAuthentikClientListsPaginatedEndpointsStrictly(t *testing.T) {
	var queries []string
	var auth string
	client := authentikServer(t, func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Path+"?"+r.URL.RawQuery)
		auth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/identity/api/v3/core/groups/":
			if r.URL.Query().Get("page") == "2" {
				fmt.Fprint(w, `{"results": [{"pk": "g2", "name": "two"}], "pagination": {"next": 0}}`)
				return
			}
			fmt.Fprint(w, `{"results": [{"pk": "g1", "name": "one", "is_superuser": true, "users_obj": [{"pk": 4, "username": "a"}], "extra": 1}], "pagination": {"next": 2}}`)
		case "/identity/api/v3/core/users/":
			fmt.Fprint(w, `{"results": [{"pk": 1, "username": "a", "is_active": true}, {"pk": 2.5, "username": "b", "is_active": true}], "pagination": {"next": 0}}`)
		default:
			fmt.Fprint(w, `[]`)
		}
	})
	groups, err := client.Groups()
	noError(t, err)
	if len(groups) != 2 || !groups[0].Superuser || groups[0].Members[0].Username != "a" || groups[1].Name != group("two") {
		t.Fatalf("groups = %+v", groups)
	}
	if !reflect.DeepEqual(queries, []string{"/identity/api/v3/core/groups/?include_users=true&page_size=100&page=1", "/identity/api/v3/core/groups/?include_users=true&page_size=100&page=2"}) {
		t.Fatalf("queries = %v", queries)
	}
	if auth != "Bearer "+testToken {
		t.Fatalf("authorization = %q", auth)
	}
	if _, err := client.Users(); err == nil {
		t.Fatal("a user with a float primary key was accepted")
	}
	if _, err := client.Flows(); err == nil || !strings.Contains(err.Error(), "result list") {
		t.Fatalf("a bare array must be rejected: %v", err)
	}
}

func TestAuthentikClientRejectsPaginationLoops(t *testing.T) {
	client := authentikServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"results": [], "pagination": {"next": 1}}`)
	})
	_, err := client.Flows()
	wantError(t, err, "pagination loop")
}

func TestAuthentikClientWritesTypedBodiesAndEscapesPaths(t *testing.T) {
	type seen struct{ method, path, body string }
	var requests []seen
	client := authentikServer(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		requests = append(requests, seen{r.Method, r.URL.EscapedPath(), string(data)})
		fmt.Fprint(w, `{"pk": 9, "key": "outpost-key-value-123456"}`)
	})
	approved := func(ap *identityplan.Approval, refusal identityplan.Refusal) *identityplan.Approval {
		t.Helper()
		if refusal != identityplan.Approved {
			t.Fatalf("refused: %v", refusal)
		}
		return ap
	}
	noError(t, client.SetGroupSuperuser(approved(newRead().ApproveGroup("nas_admin", "nas_admin", "a_b-c", roleNames(), true, false))))
	noError(t, client.AddGroupUser(approved(newRead().ApproveBootstrapMember("nas_admin", "nas_admin", "3", "akadmin", "5", 0))))
	noError(t, client.SetPassword(approved(newRead().ApprovePassword("alice", "5")), must(newPassword("p w"))))
	created, err := client.CreateProxyProvider(approved(newRead().ApproveProvider(identityplan.CreateProvider, "NAS Portal", "")),
		ProviderSettings{Name: "NAS Portal"})
	noError(t, err)
	key, err := client.OutpostTokenKey(spk("embedded"))
	noError(t, err)
	if created != pk(9) || secretText(key) != "outpost-key-value-123456" {
		t.Fatalf("created=%v key=%v", created, key)
	}
	want := []seen{
		{"PATCH", "/identity/api/v3/core/groups/a_b-c/", `{"is_superuser":true}`},
		{"POST", "/identity/api/v3/core/groups/3/add_user/", `{"pk":5}`},
		{"POST", "/identity/api/v3/core/users/5/set_password/", `{"password":"p w"}`},
	}
	if !reflect.DeepEqual(requests[:3], want) {
		t.Fatalf("requests = %+v", requests[:3])
	}
	if requests[4].path != "/identity/api/v3/core/tokens/ak-outpost-embedded-api/view_key/" {
		t.Fatalf("view_key path = %s", requests[4].path)
	}
}

func TestAuthentikErrorsNeverEchoTheTokenOrBody(t *testing.T) {
	noSleep(t)
	client := authentikServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"detail": "forbidden", "token": "upstream-secret"}`)
	})
	_, err := client.Users()
	wantError(t, err, "HTTP 403")
	if HTTPStatus(err) != 403 {
		t.Fatalf("status = %d", HTTPStatus(err))
	}
	if strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("error leaks token: %v", err)
	}
	joined := strings.Join(diagnostics, "")
	if strings.Contains(joined, "secret-token") || strings.Contains(joined, "upstream-secret") || !strings.Contains(joined, "forbidden") {
		t.Fatalf("diagnostics = %s", joined)
	}
}
