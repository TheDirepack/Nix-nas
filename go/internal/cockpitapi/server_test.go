package cockpitapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

func socketFixture(t *testing.T) string {
	t.Helper()
	// Linux limits filesystem Unix socket paths to 107 bytes, regardless of TMPDIR.
	root, err := os.MkdirTemp("/tmp", "nas-cockpit-api-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return filepath.Join(root, "run", "setup.sock")
}

func liveServer(t *testing.T, env *testEnv) (*Server, string) {
	t.Helper()
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	group, err := user.LookupGroupId(account.Gid)
	if err != nil {
		t.Fatal(err)
	}
	env.app.Cfg.CaddyUser = account.Username
	env.app.Cfg.CaddyGroup = group.Name
	socket := socketFixture(t)
	server, err := env.app.NewServer(socket)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = server.Serve(); close(done) }()
	t.Cleanup(func() { _ = server.Close(); <-done })
	return server, socket
}

type response struct {
	status int
	body   map[string]any
	raw    string
}

const setupCodeFixture = "bcde-fghj-knpr"

func signIn(name, code string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(name+":"+code))
}

// rawExchange sends a request as it is, apart from the marker for the login.
func rawExchange(t *testing.T, socket, request string) string {
	t.Helper()
	request = strings.Replace(request, "\r\n", "\r\nAuthorization: "+signIn("", setupCodeFixture)+"\r\n", 1)
	return rawAnonymous(t, socket, request)
}

func rawAnonymous(t *testing.T, socket, request string) string {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(request)); err != nil {
		return ""
	}
	var out strings.Builder
	buffer := make([]byte, 65536)
	for {
		n, err := conn.Read(buffer)
		out.Write(buffer[:n])
		if err != nil {
			return out.String()
		}
	}
}

func parseResponse(raw string) response {
	var out response
	out.raw = raw
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	if _, err := fmt.Sscanf(head, "HTTP/1.0 %d", &out.status); err != nil {
		_, _ = fmt.Sscanf(head, "HTTP/1.1 %d", &out.status)
	}
	_ = json.Unmarshal([]byte(body), &out.body)
	return out
}

func exchange(t *testing.T, socket, method, target string, headers map[string]string, body string, host string) response {
	t.Helper()
	if host == "" {
		host = "setup"
	}
	lines := []string{method + " " + target + " HTTP/1.0", "Host: " + host}
	if _, own := headers["Authorization"]; !own {
		lines = append(lines, "Authorization: "+signIn("", setupCodeFixture))
	}
	if method == "POST" {
		lines = append(lines, fmt.Sprintf("Content-Length: %d", len(body)))
	}
	for name, value := range headers {
		lines = append(lines, name+": "+value)
	}
	return parseResponse(rawAnonymous(t, socket, strings.Join(lines, "\r\n")+"\r\n\r\n"+body))
}

func submissionBody(t *testing.T) string {
	t.Helper()
	return mustJSON(t, map[string]any{
		"password": keepassFixture, "administrator": json.RawMessage(administrator()), "planDigest": repeat("a", 64),
		"devices": []string{}, "allowDestructiveStorage": false, "encryptStorage": true,
	})
}

func (e *testEnv) submits(job JobID, calls *int) {
	e.app.startFirstStartFn = func(FirstStartRequest) (StartOutcome, error) {
		if calls != nil {
			*calls++
		}
		return StartOutcome{submitted: &job}, e.app.recordActiveSetupJob(job)
	}
}

func (e *testEnv) idleHost() {
	e.app.storageHostActiveFn = func() (bool, error) { return false, nil }
}

func TestServerSocketIsGroupOnlyAndServesWithoutTCP(t *testing.T) {
	env := newTestEnv(t)
	_, socket := liveServer(t, env)
	info, err := os.Stat(socket)
	if err != nil || info.Mode().Perm() != 0o770 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket %v %v", info, err)
	}
	if dir, _ := os.Stat(filepath.Dir(socket)); dir.Mode().Perm() != 0o750 {
		t.Fatalf("directory mode %v", dir.Mode())
	}
	got := rawExchange(t, socket, "GET /setup/api/unknown HTTP/1.0\r\n\r\n")
	if !strings.Contains(strings.SplitN(got, "\r\n", 2)[0], "404") || strings.Contains(got, "8980") {
		t.Fatalf("response %q", got)
	}
}

func TestServerSocketFallsBackToOwnerOnlyWithoutTheCaddyGroup(t *testing.T) {
	env := newTestEnv(t)
	env.app.Cfg.CaddyGroup = "no-such-group-for-this-test"
	socket := socketFixture(t)
	server, err := env.app.NewServer(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	info, _ := os.Stat(socket)
	dir, _ := os.Stat(filepath.Dir(socket))
	if info.Mode().Perm() != 0o700 || dir.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", info.Mode(), dir.Mode())
	}
}

func TestServerReplacesAStaleSocketButNotAFile(t *testing.T) {
	env := newTestEnv(t)
	stale := socketFixture(t)
	dir := filepath.Dir(stale)
	_ = os.MkdirAll(dir, 0o755)
	first, err := env.app.NewServer(stale)
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	second, err := env.app.NewServer(stale)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	_ = second.Close()
	file := filepath.Join(dir, "regular")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := env.app.NewServer(file); err == nil {
		t.Fatal("a regular file was replaced by a socket")
	}
	if data, _ := os.ReadFile(file); string(data) != "x" {
		t.Fatal("regular file changed")
	}
}

func TestServeRequiresAnAbsoluteSocketPath(t *testing.T) {
	env := newTestEnv(t)
	for _, path := range []string{"relative.sock", "/run/../escape.sock", ""} {
		if err := env.app.Serve(path); err == nil || !strings.Contains(err.Error(), "absolute socket path") {
			t.Errorf("%q: %v", path, err)
		}
	}
}

func TestJobStatusReadStaysWithinJobsDirectory(t *testing.T) {
	id, err := NewJobID(strings.Repeat("a", 24))
	if err != nil {
		t.Fatal(err)
	}
	root, outside := t.TempDir(), filepath.Join(t.TempDir(), "status.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, id.String()+".json")); err != nil {
		t.Fatal(err)
	}
	if _, err := readJobStatusFile(root, id); err == nil {
		t.Fatal("job status read followed a symlink outside the jobs directory")
	}
}

func TestRequestFramingRejectsAbusiveBodies(t *testing.T) {
	env := newTestEnv(t)
	_, socket := liveServer(t, env)
	cases := []struct {
		name    string
		request string
		want    []string
	}{
		{"negative length", "POST /setup/api/nope HTTP/1.0\r\nContent-Length: -5\r\n\r\n", []string{"400"}},
		{"missing length", "POST /setup/api/nope HTTP/1.0\r\n\r\n{}", []string{"411"}},
		{"conflicting lengths", "POST /setup/api/nope HTTP/1.0\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", []string{"400"}},
		{"malformed length", "POST /setup/api/nope HTTP/1.0\r\nContent-Length: many\r\n\r\n", []string{"400"}},
		{"signed length", "POST /setup/api/nope HTTP/1.0\r\nContent-Length: +2\r\n\r\n{}", []string{"400"}},
		{"oversized", fmt.Sprintf("POST /setup/api/nope HTTP/1.0\r\nContent-Length: %d\r\n\r\n", maxJSONInputBytes+1), []string{"413"}},
		{"chunked with length", "POST /setup/api/nope HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntrue\r\n0\r\n\r\n", []string{"400"}},
		{"chunked only", "POST /setup/api/nope HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", []string{"400"}},
		{"get with length", "GET /setup/api/unknown HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}", []string{"400"}},
		{"get with chunked", "GET /setup/api/unknown HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", []string{"400"}},
		{"malformed json", "POST /setup/api/first-start/plan HTTP/1.0\r\nContent-Length: 3\r\n\r\n{{{", []string{"400"}},
		{"non-object json", "POST /setup/api/first-start/plan HTTP/1.0\r\nContent-Length: 3\r\n\r\n[1]", []string{"400"}},
		{"null json", "POST /setup/api/first-start/plan HTTP/1.0\r\nContent-Length: 4\r\n\r\nnull", []string{"400"}},
		{"invalid utf8", "POST /setup/api/first-start/plan HTTP/1.0\r\nContent-Length: 6\r\n\r\n{\"a\":\xff", []string{"400"}},
		{"lone surrogate", "POST /setup/api/first-start/plan HTTP/1.0\r\nContent-Length: 13\r\n\r\n{\"a\":\"\\ud800\"}", []string{"400"}},
		{"unsupported method", "DELETE /setup/api/first-start HTTP/1.0\r\n\r\n", []string{"501"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got := rawExchange(t, socket, test.request)
			line := strings.SplitN(got, "\r\n", 2)[0]
			for _, code := range test.want {
				if !strings.Contains(line, code) {
					t.Fatalf("status line %q, want %s (full %q)", line, code, got)
				}
			}
		})
	}
	if len(env.host.calls) != 0 {
		t.Fatalf("rejected framing reached a subprocess: %v", env.host.calls)
	}
}

func TestTruncatedBodyIsRejected(t *testing.T) {
	env := newTestEnv(t)
	_, socket := liveServer(t, env)
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("POST /setup/api/nope HTTP/1.0\r\nAuthorization: " + signIn("", setupCodeFixture) + "\r\nContent-Length: 100\r\n\r\n{\"a\":"))
	if unixConn, ok := conn.(*net.UnixConn); ok {
		_ = unixConn.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buffer := make([]byte, 4096)
	n, _ := conn.Read(buffer)
	if !strings.Contains(string(buffer[:n]), "400") || !strings.Contains(string(buffer[:n]), "truncated") {
		t.Fatalf("response %q", buffer[:n])
	}
}

func TestUnauthorizedPeerIsDisconnectedWithoutResponse(t *testing.T) {
	env := newTestEnv(t)
	env.app.Policy = func() PeerPolicy { return NewPeerPolicy(0, false) }
	_, socket := liveServer(t, env)
	me := uint32(os.Getuid())
	if me == 0 {
		t.Skip("running as root: the test process is an authorized peer")
	}
	got := rawExchange(t, socket, "GET /setup/api/unknown HTTP/1.0\r\n\r\n")
	if got != "" {
		t.Fatalf("unauthorized peer received %q", got)
	}
	if !strings.Contains(strings.Join(env.host.logged(), "\n"), "unauthorized peer") {
		t.Fatal("rejection not logged")
	}
	_, socket = liveServer(t, newTestEnv(t))
	if got := rawExchange(t, socket, "GET /setup/api/unknown HTTP/1.0\r\n\r\n"); !strings.Contains(got, "404") {
		t.Fatalf("authorized caddy-uid peer refused: %q", got)
	}
}

func TestConcurrencyIsBounded(t *testing.T) {
	env := newTestEnv(t)
	env.app.Cfg.MaxConnections = 2
	_, socket := liveServer(t, env)
	hold := make([]net.Conn, 0, 2)
	for i := 0; i < 2; i++ {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		hold = append(hold, conn)
		defer conn.Close()
	}
	time.Sleep(100 * time.Millisecond)
	extra, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_, _ = extra.Write([]byte("GET /setup/api/unknown HTTP/1.0\r\n\r\n"))
	_ = extra.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer := make([]byte, 1024)
	if n, _ := extra.Read(buffer); n != 0 {
		t.Fatalf("connection beyond the limit was served: %q", buffer[:n])
	}
	_ = hold[0].Close()
	time.Sleep(150 * time.Millisecond)
	if got := rawExchange(t, socket, "GET /setup/api/unknown HTTP/1.0\r\n\r\n"); !strings.Contains(got, "404") {
		t.Fatalf("slot not released: %q", got)
	}
}

func TestSlowRequestsAreCutOffByTheWallClockDeadline(t *testing.T) {
	for name, prefix := range map[string]string{
		"slow body":    "POST /setup/api/nope HTTP/1.1\r\nHost: x\r\nAuthorization: " + signIn("", setupCodeFixture) + "\r\nContent-Length: 100\r\n\r\n{",
		"trickle head": "POST /setup/api/nope HTTP/1.1\r\nHost: x\r\nX-Trickle: ",
		"trickle body": "POST /setup/api/nope HTTP/1.1\r\nHost: x\r\nAuthorization: " + signIn("", setupCodeFixture) + "\r\nContent-Length: 100\r\n\r\n{",
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			env.app.Cfg.SocketTimeout = 400 * time.Millisecond
			env.app.Cfg.MaxConnections = 1
			_, socket := liveServer(t, env)
			conn, err := net.Dial("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_, _ = conn.Write([]byte(prefix))
			stop := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				ticker := time.NewTicker(80 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-stop:
						return
					case <-ticker.C:
						if _, err := conn.Write([]byte("a")); err != nil {
							return
						}
					}
				}
			}()
			defer func() { close(stop); wg.Wait() }()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				probe, err := net.Dial("unix", socket)
				if err == nil {
					_, _ = probe.Write([]byte("GET /setup/api/unknown HTTP/1.0\r\n\r\n"))
					_ = probe.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
					buffer := make([]byte, 256)
					n, _ := probe.Read(buffer)
					probe.Close()
					if strings.Contains(string(buffer[:n]), "401") {
						return
					}
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Fatal("a trickling connection kept its slot past the deadline")
		})
	}
}

func TestSlowStatusPreparationOutlivesTheReadDeadline(t *testing.T) {
	env := newTestEnv(t)
	env.app.Cfg.SocketTimeout = 150 * time.Millisecond
	env.host.on([]string{"nas-setup", "prepare-first-start"}, ok(`{"status":"ready"}`), nil)
	slow := env.host.run
	env.app.Runner = func(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error) {
		time.Sleep(400 * time.Millisecond)
		return slow(argv, opts)
	}
	_, socket := liveServer(t, env)
	got := exchange(t, socket, "GET", "/setup/api/first-start", nil, "", "")
	if got.status != 200 || got.body["status"] != "ready" {
		t.Fatalf("%+v", got)
	}
}

func TestCrossOriginPostsCannotReachSetupMutations(t *testing.T) {
	env := newTestEnv(t)
	_, socket := liveServer(t, env)
	for _, test := range []struct{ host, origin string }{
		{"setup", "https://untrusted.setup"}, {"setup", "null"}, {"setup", "http://setup"}, {"setup", "https://setup.evil"},
		{"setup", "https://setup:8443"}, {"setup:443", "https://setup:8443"}, {"setup:8443", "https://setup"},
		{"setup:8443", "https://setup:8443:443"}, {"setup", "https://setup/"},
	} {
		got := exchange(t, socket, "POST", "/setup/api/first-start/plan", map[string]string{"Origin": test.origin, "Content-Type": "text/plain"}, "{}", test.host)
		if got.status != 403 {
			t.Errorf("%v: status %d", test, got.status)
		}
	}
	two := rawExchange(t, socket, "POST /setup/api/first-start/plan HTTP/1.0\r\nHost: setup\r\nOrigin: https://setup\r\nOrigin: https://setup\r\nContent-Length: 2\r\n\r\n{}")
	if !strings.Contains(two, "403") {
		t.Errorf("duplicate Origin headers accepted: %q", two)
	}
	if len(env.host.calls) != 0 {
		t.Fatalf("cross-origin request reached a command: %v", env.host.calls)
	}
}

func TestSameOriginAndNonBrowserSetupPostsRemainSupported(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"nas-setup"}, ok(`{"ok":true}`), nil)
	_, socket := liveServer(t, env)
	for _, test := range []struct{ host, origin string }{
		{"setup", "https://setup"}, {"setup", "https://SETUP"}, {"setup:443", "https://setup"}, {"setup", "https://setup:443"},
		{"[2001:db8::1]:443", "https://[2001:db8::1]"}, {"setup:8443", "https://setup:8443"}, {"setup", ""},
	} {
		headers := map[string]string{}
		if test.origin != "" {
			headers["Origin"] = test.origin
		}
		if got := exchange(t, socket, "POST", "/setup/api/first-start/plan", headers, "{}", test.host); got.status != 200 {
			t.Errorf("%v: status %d", test, got.status)
		}
	}
}

func TestPlanCreationUsesTheFixedCommandAndStdin(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"nas-setup", "create-first-start-plan"}, ok(`{"status":"ready"}`), nil)
	env.host.on([]string{"nas-setup", "storage-options"}, ok(`{"devices":[]}`), nil)
	_, socket := liveServer(t, env)
	request := `{"storage":{"createPool":true,"devices":["/dev/vdb"]}}`
	got := exchange(t, socket, "POST", "/setup/api/first-start/plan", nil, request, "")
	if got.status != 200 || got.body["status"] != "ready" {
		t.Fatalf("%+v", got)
	}
	call := env.host.callsFor("nas-setup", "create-first-start-plan")[0]
	if !call.opts.HasInput || call.opts.Input != request || call.opts.Timeout != 60*time.Second ||
		strings.Join(call.argv, " ") != "nas-setup create-first-start-plan --config "+env.app.Cfg.FirstStartConfig {
		t.Fatalf("call %+v", call)
	}
	got = exchange(t, socket, "GET", "/setup/api/storage-options", nil, "", "")
	if got.status != 200 || got.body["devices"] == nil {
		t.Fatalf("%+v", got)
	}
	got = exchange(t, socket, "POST", "/setup/api/first-start/plan", nil, "", "")
	if got.status != 200 || env.host.callsFor("nas-setup", "create-first-start-plan")[1].opts.Input != "{}" {
		t.Fatalf("empty plan body: %+v", got)
	}
}

func TestPlanCreationExplainsInvalidStorageNames(t *testing.T) {
	env := newTestEnv(t)
	_, socket := liveServer(t, env)
	for _, test := range []struct{ body, message string }{
		{`{"storage":{},"pool":"mirror-test"}`, "Enter a pool name"},
		{`{"storage":{},"pool":"tank","dataset":"other/nas"}`, "Enter a dataset below the chosen pool"},
	} {
		got := exchange(t, socket, "POST", "/setup/api/first-start/plan", nil, test.body, "")
		if message, _ := got.body["error"].(string); got.status != 400 || !strings.Contains(message, test.message) {
			t.Errorf("%s: %+v", test.body, got)
		}
	}
	if got := env.host.callsFor("nas-setup", "create-first-start-plan"); len(got) != 0 {
		t.Fatalf("invalid names reached the setup command: %+v", got)
	}
}

func TestAnExistingPoolIsImportedOnlyAsRequested(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"nas-setup", "inspect-pool"}, ok(`{"volumes":[]}`), nil)
	env.host.on([]string{"nas-setup", "import-pool"}, ok(`{"poolPresent":true}`), nil)
	_, socket := liveServer(t, env)
	if got := exchange(t, socket, "POST", "/setup/api/storage/inspect", nil, "{}", ""); got.status != 200 || got.body["volumes"] == nil {
		t.Fatalf("%+v", got)
	}
	for body, want := range map[string]string{
		"{}":                                 "nas-setup import-pool",
		`{"usedElsewhere":true}`:             "nas-setup import-pool --used-elsewhere",
		`{"pool":"old","dataset":"old/box"}`: "nas-setup import-pool --pool=old --dataset=old/box",
	} {
		before := len(env.host.callsFor("nas-setup", "import-pool"))
		got := exchange(t, socket, "POST", "/setup/api/storage/import", nil, body, "")
		calls := env.host.callsFor("nas-setup", "import-pool")
		if got.status != 200 || len(calls) != before+1 || strings.Join(calls[before].argv, " ") != want {
			t.Fatalf("%s: %+v, %+v", body, got, calls)
		}
	}
	for _, body := range []string{`{"force":true}`, `{"usedElsewhere":"yes"}`} {
		if got := exchange(t, socket, "POST", "/setup/api/storage/import", nil, body, ""); got.status == 200 {
			t.Errorf("%s was accepted", body)
		}
	}
}

func TestFirstStartRejectsLooseSubmissionsBeforeAnyState(t *testing.T) {
	env := newTestEnv(t)
	env.app.storageHostActiveFn = func() (bool, error) { t.Fatal("state consulted"); return false, nil }
	env.app.startFirstStartFn = func(FirstStartRequest) (StartOutcome, error) { t.Fatal("submitted"); return StartOutcome{}, nil }
	_, socket := liveServer(t, env)
	for name, body := range map[string]string{
		"empty object": "{}", "empty": "", "extra field": strings.Replace(submissionBody(t), "{", `{"extra":1,`, 1),
		"string flag": strings.Replace(submissionBody(t), `"encryptStorage":true`, `"encryptStorage":"true"`, 1),
	} {
		if got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, body, ""); got.status != 400 {
			t.Errorf("%s: %d %v", name, got.status, got.body)
		}
	}
}

func TestFirstStartRouteRejectsStaleDigestBeforeTheLockProbe(t *testing.T) {
	env := newTestEnv(t)
	env.idleHost()
	env.prepare(map[string]any{"status": "ready", "planDigest": repeat("c", 64)})
	env.app.OperationFree = nil
	_, socket := liveServer(t, env)
	got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	if got.status != 400 || !strings.Contains(got.body["error"].(string), "plan is stale") {
		t.Fatalf("%+v", got)
	}
	if _, ok := env.app.readActiveSetupJob(); ok {
		t.Fatal("active job recorded")
	}
	if _, err := os.Stat(env.app.Cfg.RequestRoot); !os.IsNotExist(err) {
		t.Fatal("secrets staged")
	}
}

func TestSubmissionIsHermeticWithoutASystemdHost(t *testing.T) {
	env := newTestEnv(t)
	calls := 0
	env.idleHost()
	env.submits(jobID("a"), &calls)
	_, socket := liveServer(t, env)
	got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	if got.status != 200 || got.body["jobId"] != repeat("a", 24) || calls != 1 {
		t.Fatalf("%+v", got)
	}
	if len(env.host.calls) != 0 {
		t.Fatalf("submission queried the host: %v", env.host.calls)
	}
}

func TestSlowSubmissionReturnsTheJobAfterTheReadDeadline(t *testing.T) {
	env := newTestEnv(t)
	env.app.Cfg.SocketTimeout = 150 * time.Millisecond
	env.idleHost()
	job := jobID("a")
	env.app.startFirstStartFn = func(FirstStartRequest) (StartOutcome, error) {
		time.Sleep(400 * time.Millisecond)
		return StartOutcome{submitted: &job}, nil
	}
	_, socket := liveServer(t, env)
	got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	if got.status != 200 || got.body["jobId"] != job.String() {
		t.Fatalf("%+v", got)
	}
	env.writeJob(t, job.String(), "running")
}

func TestConcurrentSubmissionDoesNotReplaceRunningJobTracking(t *testing.T) {
	env := newTestEnv(t)
	env.idleHost()
	entered, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var calls []string
	env.app.startFirstStartFn = func(FirstStartRequest) (StartOutcome, error) {
		mu.Lock()
		letter := "a"
		if len(calls) > 0 {
			letter = "b"
		}
		calls = append(calls, letter)
		mu.Unlock()
		job := jobID(letter)
		if letter == "a" {
			close(entered)
			<-release
		}
		return StartOutcome{submitted: &job}, env.app.recordActiveSetupJob(job)
	}
	env.writeJob(t, repeat("a", 24), "running")
	_, socket := liveServer(t, env)
	firstDone := make(chan response, 1)
	go func() {
		firstDone <- exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first submission never started")
	}
	second := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	close(release)
	first := <-firstDone
	if second.status != 409 || first.status != 200 {
		t.Fatalf("statuses %d %d", second.status, first.status)
	}
	if got, ok := env.app.readActiveSetupJob(); !ok || got.String() != repeat("a", 24) || len(calls) != 1 {
		t.Fatalf("tracking replaced: %v %v", got, calls)
	}
}

func TestRunningOrPendingJobRejectsNewSubmission(t *testing.T) {
	for _, state := range []string{"pending", "submitted", "running", "unknown"} {
		t.Run(state, func(t *testing.T) {
			env := newTestEnv(t)
			env.idleHost()
			job := jobID("a")
			env.writeJob(t, job.String(), "running")
			_ = env.app.recordActiveSetupJob(job)
			env.writeJob(t, job.String(), state)
			var asked []JobID
			env.app.firstStartWorkerLiveFn = func(j JobID) (bool, error) { asked = append(asked, j); return true, nil }
			submitted := 0
			env.submits(jobID("b"), &submitted)
			_, socket := liveServer(t, env)
			got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
			if got.status != 409 || len(asked) != 1 || asked[0] != job || submitted != 0 {
				t.Fatalf("%+v asked %v submitted %d", got, asked, submitted)
			}
			env.writeJob(t, job.String(), "running")
		})
	}
}

func TestStaleRunningJobCanBeResubmittedAfterTheWorkerExits(t *testing.T) {
	for _, state := range []string{"running", "pending", "submitted", "unknown"} {
		t.Run(state, func(t *testing.T) {
			env := newTestEnv(t)
			env.idleHost()
			old := jobID("a")
			env.writeJob(t, old.String(), "running")
			_ = env.app.recordActiveSetupJob(old)
			env.writeJob(t, old.String(), state)
			env.app.firstStartWorkerLiveFn = func(JobID) (bool, error) { return false, nil }
			env.submits(jobID("b"), nil)
			_, socket := liveServer(t, env)
			got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
			if got.status != 200 || got.body["jobId"] != repeat("b", 24) {
				t.Fatalf("%+v", got)
			}
			if active, _ := env.app.readActiveSetupJob(); active != jobID("b") {
				t.Fatalf("active %v", active)
			}
			env.writeJob(t, old.String(), "running")
			env.writeJob(t, repeat("b", 24), "running")
		})
	}
}

func TestFirstStartBlocksWhenStorageHostIsActiveOrUnknown(t *testing.T) {
	for name, test := range map[string]struct {
		active bool
		err    error
		status int
	}{"active": {true, nil, 409}, "unknown": {false, statusError(503, "storage state unavailable"), 503}} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			job := jobID("a")
			env.writeJob(t, job.String(), "running")
			_ = env.app.recordActiveSetupJob(job)
			env.app.firstStartWorkerLiveFn = func(JobID) (bool, error) { return false, nil }
			env.app.storageHostActiveFn = func() (bool, error) { return test.active, test.err }
			env.app.startFirstStartFn = func(FirstStartRequest) (StartOutcome, error) { t.Fatal("submitted"); return StartOutcome{}, nil }
			_, socket := liveServer(t, env)
			got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
			if got.status != test.status {
				t.Fatalf("%+v", got)
			}
			if active, _ := env.app.readActiveSetupJob(); active != job {
				t.Fatal("tracking replaced")
			}
		})
	}
}

func TestUnavailableWorkerStateNeverOverwritesTrackedJob(t *testing.T) {
	env := newTestEnv(t)
	env.idleHost()
	job := jobID("a")
	env.writeJob(t, job.String(), "running")
	_ = env.app.recordActiveSetupJob(job)
	env.app.firstStartWorkerLiveFn = func(JobID) (bool, error) { return false, statusError(503, "systemd unavailable") }
	env.app.startFirstStartFn = func(FirstStartRequest) (StartOutcome, error) { t.Fatal("submitted"); return StartOutcome{}, nil }
	_, socket := liveServer(t, env)
	got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	if got.status != 503 || !strings.Contains(got.body["error"].(string), "systemd unavailable") {
		t.Fatalf("%+v", got)
	}
	if active, _ := env.app.readActiveSetupJob(); active != job {
		t.Fatal("tracking replaced")
	}
}

func TestSubmissionObeysTheProcessSharedClaimLock(t *testing.T) {
	env := newTestEnv(t)
	env.app.startFirstStartFn = func(FirstStartRequest) (StartOutcome, error) { t.Fatal("submitted"); return StartOutcome{}, nil }
	_, socket := liveServer(t, env)
	release, err := env.app.submissionGuard()
	if err != nil {
		t.Fatal(err)
	}
	// A second descriptor models another process holding the claim.
	other := &App{Cfg: env.app.Cfg}
	if _, err := other.submissionGuard(); errorStatus(err) != 409 {
		t.Fatalf("second claimant: %v", err)
	}
	release()
	release2, err := other.submissionGuard()
	if err != nil {
		t.Fatalf("claim not released: %v", err)
	}
	holder := release2
	got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	holder()
	if got.status != 409 {
		t.Fatalf("%+v", got)
	}
}

func TestFailedLaunchDoesNotReplacePreviousTerminalJob(t *testing.T) {
	env := newTestEnv(t)
	env.idleHost()
	job := jobID("a")
	_ = env.app.recordActiveSetupJob(job)
	env.writeJob(t, job.String(), "running")
	env.writeJob(t, job.String(), "failed")
	env.app.startFirstStartFn = func(FirstStartRequest) (StartOutcome, error) { return StartOutcome{}, errors.New("launch failed") }
	_, socket := liveServer(t, env)
	got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	if got.status != 400 {
		t.Fatalf("%+v", got)
	}
	if active, _ := env.app.readActiveSetupJob(); active != job {
		t.Fatal("tracking replaced")
	}
}

func (e *testEnv) completedPrepared(t *testing.T) PreparedStart {
	t.Helper()
	state := map[string]any{"schemaVersion": 2, "status": "complete", "planDigest": repeat("c", 64), "completedAt": 1234}
	if err := os.WriteFile(e.app.Cfg.SetupState, []byte(mustJSON(t, state)), 0o600); err != nil {
		t.Fatal(err)
	}
	return prepared(t, state)
}

func TestJobStatusKeepsAJobWhoseStatusCannotBeRead(t *testing.T) {
	env := newTestEnv(t)
	_, socket := liveServer(t, env)
	job := jobID("a")
	_ = env.app.recordActiveSetupJob(job)
	// A directory in place of the status file fails like a transient read error.
	if err := os.MkdirAll(filepath.Join(env.app.Cfg.JobsDir, job.String()+".json"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := exchange(t, socket, "GET", "/setup/api/first-start/job", nil, "", ""); got.status < 400 || got.status == 404 {
		t.Fatalf("%+v", got)
	}
	if _, ok := env.app.readActiveSetupJob(); !ok {
		t.Fatal("the active job was forgotten")
	}
}

func TestJobStatusChecksTheMatchingSystemdState(t *testing.T) {
	job := jobID("a")
	unit := "nas-first-start-" + job.String() + ".service"
	for _, test := range []struct{ load, active, want string }{
		{"loaded", "active", "running"}, {"loaded", "activating", "running"}, {"loaded", "inactive", "failed"},
		{"loaded", "failed", "failed"}, {"not-found", "inactive", "failed"},
	} {
		t.Run(test.load+"/"+test.active, func(t *testing.T) {
			env := newTestEnv(t)
			env.idleHost()
			_ = env.app.recordActiveSetupJob(job)
			text := mustJSON(t, map[string]any{"schemaVersion": 1, "jobId": job.String(), "status": "running", "error": "retained diagnostic"})
			_ = os.MkdirAll(env.app.Cfg.JobsDir, 0o755)
			path := filepath.Join(env.app.Cfg.JobsDir, job.String()+".json")
			_ = os.WriteFile(path, []byte(text), 0o600)
			env.host.on([]string{"systemctl", "show"}, ok("Id="+unit+"\nLoadState="+test.load+"\nActiveState="+test.active+"\n"), nil)
			_, socket := liveServer(t, env)
			got := exchange(t, socket, "GET", "/setup/api/first-start/job", nil, "", "")
			if got.status != 200 || got.body["status"] != test.want || got.body["error"] != "retained diagnostic" {
				t.Fatalf("%+v", got)
			}
			if after, _ := os.ReadFile(path); string(after) != text {
				t.Fatal("resume rewrote durable progress")
			}
			if test.want == "failed" && (got.body["previousStatus"] != "running" || !strings.Contains(got.body["message"].(string), "stopped")) {
				t.Fatalf("%+v", got.body)
			}
		})
	}
}

func TestJobStatusQueryFailureOrDetachedStoragePreservesTracking(t *testing.T) {
	for name, test := range map[string]struct {
		workerErr  error
		storage    bool
		storageErr error
		status     int
	}{
		"worker":         {statusError(503, "worker state unavailable"), false, nil, 503},
		"storage active": {nil, true, nil, 409},
		"storage error":  {nil, false, statusError(503, "storage state unavailable"), 503},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t)
			job := jobID("a")
			env.writeJob(t, job.String(), "running")
			_ = env.app.recordActiveSetupJob(job)
			env.app.firstStartWorkerLiveFn = func(JobID) (bool, error) { return false, test.workerErr }
			env.app.storageHostActiveFn = func() (bool, error) { return test.storage, test.storageErr }
			_, socket := liveServer(t, env)
			got := exchange(t, socket, "GET", "/setup/api/first-start/job", nil, "", "")
			if got.status != test.status || got.body["error"] == nil {
				t.Fatalf("%+v", got)
			}
			if active, _ := env.app.readActiveSetupJob(); active != job {
				t.Fatal("tracking cleared")
			}
		})
	}
}

func TestJobStatusTerminalStatusDoesNotRequireAWorker(t *testing.T) {
	for _, state := range []string{"failed", "complete"} {
		env := newTestEnv(t)
		job := jobID("a")
		env.writeJob(t, job.String(), state)
		_ = env.app.recordActiveSetupJob(job)
		env.app.firstStartWorkerLiveFn = func(JobID) (bool, error) { t.Fatal("queried terminal worker"); return false, nil }
		_, socket := liveServer(t, env)
		got := exchange(t, socket, "GET", "/setup/api/first-start/job", nil, "", "")
		if got.status != 200 || got.body["status"] != state {
			t.Fatalf("%s: %+v", state, got)
		}
	}
}

func TestJobStatusOfAnUnreadableJobClearsTracking(t *testing.T) {
	env := newTestEnv(t)
	job := jobID("a")
	env.writeJob(t, job.String(), "running")
	_ = env.app.recordActiveSetupJob(job)
	_ = os.WriteFile(filepath.Join(env.app.Cfg.JobsDir, job.String()+".json"), []byte("{"), 0o600)
	_, socket := liveServer(t, env)
	got := exchange(t, socket, "GET", "/setup/api/first-start/job", nil, "", "")
	if got.status != 404 {
		t.Fatalf("%+v", got)
	}
	if _, ok := env.app.readActiveSetupJob(); ok {
		t.Fatal("tracking kept")
	}
}

func TestManualRecoveryIsVisibleAndBlocksSubmissionUntilAcknowledged(t *testing.T) {
	env := newTestEnv(t)
	env.idleHost()
	status := map[string]any{"status": "manual-recovery-required", "message": "Setup needs manual recovery", "setupJournal": map[string]any{"step": "identity-database-regeneration"}}
	env.prepare(status)
	env.app.OperationFree = nil
	_, socket := liveServer(t, env)
	got := exchange(t, socket, "GET", "/setup/api/first-start", nil, "", "")
	if got.status != 200 || got.body["status"] != "manual-recovery-required" || got.body["planDigest"] != nil {
		t.Fatalf("%+v", got)
	}
	got = exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	if got.status != 400 || !strings.Contains(got.body["error"].(string), "needs manual recovery") {
		t.Fatalf("%+v", got)
	}
	if got := exchange(t, socket, "GET", "/setup/api/first-start/job", nil, "", ""); got.status != 404 {
		t.Fatalf("resume: %+v", got)
	}
	if _, ok := env.app.readActiveSetupJob(); ok {
		t.Fatal("tracking recorded")
	}
}

func TestHandlersRefuseAConnectionWithoutAuthorization(t *testing.T) {
	env := newTestEnv(t)
	handler := &setupHandler{app: env.app}
	for _, auth := range []any{nil, Authorized{}} {
		recorder := &recorderWriter{header: map[string][]string{}}
		request := mustRequest(t, "GET", "/setup/api/first-start")
		if auth != nil {
			request = request.WithContext(context.WithValue(request.Context(), authorizedKey{}, auth))
		}
		handler.ServeHTTP(recorder, request)
		if recorder.status != 403 || len(env.host.calls) != 0 {
			t.Fatalf("status %d calls %v", recorder.status, env.host.calls)
		}
	}
}

type recorderWriter struct {
	header map[string][]string
	status int
	body   []byte
}

func (r *recorderWriter) Header() http.Header { return r.header }
func (r *recorderWriter) Write(b []byte) (int, error) {
	r.body = append(r.body, b...)
	return len(b), nil
}
func (r *recorderWriter) WriteHeader(status int) { r.status = status }

func mustRequest(t *testing.T, method, target string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.RequestURI = target
	return request
}

func TestEveryRequestNeedsTheSetupCode(t *testing.T) {
	env := newTestEnv(t)
	env.host.on([]string{"systemctl", "reboot"}, ok(""), nil)
	_, socket := liveServer(t, env)
	refused := func(authorization string, targets ...string) {
		t.Helper()
		for _, target := range append(targets, "GET /setup/api/login") {
			// The announced body never arrives, so the head alone decides.
			started := time.Now()
			got := rawAnonymous(t, socket, target+" HTTP/1.1\r\nHost: x\r\n"+authorization+"Content-Length: 100000\r\n\r\n{")
			if !strings.HasPrefix(got, "HTTP/1.1 401") || !strings.Contains(got, "\r\nWww-Authenticate: Basic ") || time.Since(started) > 3*time.Second {
				t.Fatalf("%s with %q: %q", target, authorization, got)
			}
		}
	}
	refused("", "GET /setup/api/first-start", "GET /setup/api/first-start/job", "GET /setup/api/unknown",
		"POST /setup/api/first-start/run", "POST /setup/api/reboot", "PUT /setup/api/reboot")
	for _, code := range []string{"", "bcde", "bcde-fghj-knps", "bcde-fghj-knpr-b"} {
		refused("Authorization: " + signIn("", code) + "\r\n")
	}
	refused("Authorization: Bearer " + setupCodeFixture + "\r\n")
	for _, code := range []string{setupCodeFixture, "bcdefghjknpr", "BCDE FGHJ KNPR"} {
		if got := exchange(t, socket, "GET", "/setup/api/login", map[string]string{"Authorization": signIn("anyone", code)}, "", ""); got.status != 200 {
			t.Errorf("%q: %+v", code, got)
		}
	}
	for _, content := range []string{"", "\n"} {
		if err := os.WriteFile(env.app.Cfg.SetupCode, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		refused("Authorization: " + signIn("", content) + "\r\n")
	}
	if err := os.Remove(env.app.Cfg.SetupCode); err != nil {
		t.Fatal(err)
	}
	refused("Authorization: " + signIn("", "") + "\r\n")
	if len(env.host.calls) != 0 {
		t.Fatalf("a refused request reached a command: %v", env.host.calls)
	}
}

func TestLogsNeverCarryPathsQueriesOrTheCode(t *testing.T) {
	env := newTestEnv(t)
	env.idleHost()
	env.submits(jobID("a"), nil)
	_, socket := liveServer(t, env)
	exchange(t, socket, "GET", "/setup/api/first-start/job?code="+setupCodeFixture, nil, "", "")
	exchange(t, socket, "GET", "/secret/"+setupCodeFixture, nil, "", "")
	exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), "")
	logs := env.host.logged()
	for _, line := range logs {
		if strings.Contains(line, setupCodeFixture) || strings.Contains(line, "?") || strings.Contains(line, "/secret") || strings.Contains(line, keepassFixture) {
			t.Fatalf("log leaked request detail: %q", line)
		}
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "nas-setup-api GET /setup/api/first-start/job") || !strings.Contains(joined, "nas-setup-api GET unknown") {
		t.Fatalf("logs %q", joined)
	}
}

func TestJobStatusFollowsTheRecordedJob(t *testing.T) {
	env := newTestEnv(t)
	env.idleHost()
	env.host.on([]string{"nas-setup", "prepare-first-start"}, ok(`{"status":"ready"}`), nil)
	_, socket := liveServer(t, env)
	poll := func() response { return exchange(t, socket, "GET", "/setup/api/first-start/job", nil, "", "") }
	if got := poll(); got.status != 404 {
		t.Fatalf("%+v", got)
	}
	job := jobID("a")
	env.writeJob(t, job.String(), "running")
	_ = env.app.recordActiveSetupJob(job)
	for live, want := range map[bool]string{true: "running", false: "failed"} {
		env.app.firstStartWorkerLiveFn = func(JobID) (bool, error) { return live, nil }
		if got := poll(); got.status != 200 || got.body["status"] != want || got.body["jobId"] != job.String() {
			t.Fatalf("worker live %v: %+v", live, got)
		}
	}
	// A worker that reports and exits between the two reads has not failed.
	env.app.firstStartWorkerLiveFn = func(JobID) (bool, error) {
		env.writeJob(t, job.String(), "complete")
		return false, nil
	}
	if got := poll(); got.status != 200 || got.body["status"] != "complete" {
		t.Fatalf("%+v", got)
	}
}

func TestCompletedSetupIsReportedWithoutAJob(t *testing.T) {
	env := newTestEnv(t)
	env.idleHost()
	complete := env.completedPrepared(t)
	env.host.on([]string{"nas-setup", "prepare-first-start"}, ok(mustJSON(t, map[string]any{"status": "complete", "planDigest": complete.PlanDigest, "completedAt": 1234})), nil)
	_ = env.app.recordActiveSetupJob(jobID("a"))
	env.app.firstStartWorkerLiveFn = func(JobID) (bool, error) { return false, nil }
	env.app.startFirstStartFn = func(FirstStartRequest) (StartOutcome, error) { return StartOutcome{complete: &complete}, nil }
	_, socket := liveServer(t, env)
	if got := exchange(t, socket, "POST", "/setup/api/first-start/run", nil, submissionBody(t), ""); got.status != 200 || got.body["status"] != "complete" {
		t.Fatalf("%+v", got)
	}
	if _, ok := env.app.readActiveSetupJob(); ok {
		t.Fatal("active job kept")
	}
	if got := exchange(t, socket, "GET", "/setup/api/first-start/job", nil, "", ""); got.status != 200 || got.body["status"] != "complete" {
		t.Fatalf("%+v", got)
	}
}

func TestRebootWaitsForTheCompletedJob(t *testing.T) {
	env := newTestEnv(t)
	job := jobID("a")
	env.writeJob(t, job.String(), "running")
	_ = env.app.recordActiveSetupJob(job)
	env.host.on([]string{"systemctl", "reboot"}, ok(""), nil)
	_, socket := liveServer(t, env)
	reboot := func(headers map[string]string, body string) response {
		return exchange(t, socket, "POST", "/setup/api/reboot", headers, body, "")
	}
	if got := reboot(nil, ""); got.status != 400 {
		t.Fatalf("reboot before completion: %+v", got)
	}
	env.completedPrepared(t)
	if got := reboot(nil, ""); got.status != 400 {
		t.Fatalf("reboot during the job: %+v", got)
	}
	env.writeJob(t, job.String(), "complete")
	if got := reboot(map[string]string{"Origin": "https://other"}, ""); got.status != 403 {
		t.Fatalf("reboot from another site: %+v", got)
	}
	if got := reboot(nil, "{}"); got.status != 400 || len(env.host.callsFor("systemctl", "reboot")) != 0 {
		t.Fatalf("reboot with a body: %+v", got)
	}
	if got := reboot(nil, ""); got.status != 200 || got.body["rebooting"] != true {
		t.Fatalf("%+v", got)
	}
	if _, ok := env.app.readActiveSetupJob(); ok {
		t.Fatal("active job kept")
	}
}
