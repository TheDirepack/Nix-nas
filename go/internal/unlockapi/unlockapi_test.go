package unlockapi

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func TestSlotReleaseIsIdempotentAndDoesNotReleaseNextAttempt(t *testing.T) {
	now := time.Unix(100, 0)
	th := NewThrottle()
	slot, err := th.Acquire(now)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); slot.Release(false, now) }()
	}
	wg.Wait()
	if got := th.RetryAfter(now); got != 5 {
		t.Fatalf("backoff: %d", got)
	}
	if blocked, err := th.Acquire(now); err == nil || blocked != nil {
		t.Fatal("backoff must reject acquisition")
	}
	next, err := th.Acquire(now.Add(5 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	slot.Release(true, now)
	if !th.Busy() {
		t.Fatal("stale release freed the next slot")
	}
	next.Release(false, now.Add(5*time.Second))
	if got := th.RetryAfter(now.Add(5 * time.Second)); got != 10 {
		t.Fatalf("backoff reset or applied twice: %d", got)
	}
}

func TestBackoffDoublesCapsAndResets(t *testing.T) {
	now := time.Unix(100, 0)
	th := NewThrottle()
	slot, err := th.Acquire(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, busy := th.Acquire(now); busy == nil || busy.status != http.StatusConflict {
		t.Fatal("a second attempt must be refused as busy")
	}
	slot.Release(false, now)
	if got := th.RetryAfter(now); got != 5 {
		t.Fatalf("first backoff %d", got)
	}
	if _, e := th.Acquire(now); e == nil || e.status != http.StatusTooManyRequests || e.retryAfter != 5 {
		t.Fatalf("throttled attempt: %+v", e)
	}
	now = now.Add(5 * time.Second)
	slot, _ = th.Acquire(now)
	slot.Release(false, now)
	if got := th.RetryAfter(now); got != 10 {
		t.Fatalf("second backoff %d", got)
	}
	for range 30 {
		now = now.Add(FailureBackoffMax)
		slot, _ = th.Acquire(now)
		slot.Release(false, now)
	}
	if got := th.RetryAfter(now); got != int(FailureBackoffMax.Seconds()) {
		t.Fatalf("capped backoff %d", got)
	}
	if got := th.RetryAfter(now.Add(-24 * time.Hour)); got != int(FailureBackoffMax.Seconds()) {
		t.Fatalf("a clock that stepped back extended the wait to %d", got)
	}
	now = now.Add(FailureBackoffMax)
	slot, _ = th.Acquire(now)
	slot.Release(true, now)
	if th.RetryAfter(now) != 0 {
		t.Fatal("success must reset the backoff")
	}
}

func TestUnusedSlotLeavesFailureHistoryIntact(t *testing.T) {
	now := time.Unix(100, 0)
	th := NewThrottle()
	first, err := th.Acquire(now)
	if err != nil {
		t.Fatal(err)
	}
	first.Release(false, now)
	now = now.Add(FailureBackoffBase)
	unused, err := th.Acquire(now)
	if err != nil {
		t.Fatal(err)
	}
	unused.abandon()
	next, err := th.Acquire(now)
	if err != nil {
		t.Fatal(err)
	}
	next.Release(false, now)
	if got := th.RetryAfter(now); got != 10 {
		t.Fatalf("failure history after unused slot: %d", got)
	}
}

func TestGroupHeaderParsing(t *testing.T) {
	for header, want := range map[string]bool{
		"nas_admin": true, "users|nas_admin": true, "nas_admin|users": true, "nas_admins|users": false, "": false,
		"nas_administrators": false, "nas_admin, users": false, "x,nas_admin": false, " nas_admin": false,
		"nas_admin |users": false, "NAS_ADMIN": false, "nas_admin\t": false,
	} {
		if GroupsIncludeAdmin(header) != want {
			t.Errorf("%q", header)
		}
	}
}

func TestOutcomeMappingIsExhaustive(t *testing.T) {
	want := map[Outcome]int{Activated: 200, WrongPassword: 401, ActivationFailed: 500, RecoveryRequired: 500, RolledBack: 500, RollbackIncomplete: 500, CommitCleanupFailed: 500, TimedOut: 504}
	for o, status := range want {
		if o.status() != status {
			t.Errorf("%d -> %d", o, o.status())
		}
	}
}

func TestSameOrigin(t *testing.T) {
	cases := []struct {
		host, origin string
		ok           bool
	}{
		{"nas.local:8443", "https://nas.local:8443", true},
		{"nas.local", "https://nas.local", true},
		{"nas.local", "https://nas.local:443", false},
		{"nas.local", "https://nas.local.evil.example", false},
		{"[fd00::1]:8443", "https://[fd00::1]:8443", true},
		{"nas.local:8443", "http://nas.local:8443", false},
		{"nas.local:8443", "https://evil.example", false},
		{"nas.local:8443", "null", false},
		{"nas.local:8443", "", false},
		{"", "https://", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodPost, "/unlock/api/activate", nil)
		r.Host = c.host
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if got := sameOrigin(r) == nil; got != c.ok {
			t.Errorf("%s / %s: %v", c.host, c.origin, got)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Host = "nas.local"
	r.Header.Add("Origin", "https://nas.local")
	r.Header.Add("Origin", "https://nas.local")
	if sameOrigin(r) == nil {
		t.Error("duplicate Origin headers must be refused")
	}
}

func TestBodyContract(t *testing.T) {
	for body, ok := range map[string]bool{
		"correct horse":           true,
		`{"password":"literal"}`:  true,
		"café 😀":                  true,
		strings.Repeat("é", 4096): true,
		strings.Repeat("😀", 4096): true,
		strings.Repeat("x", 4097): false,
		"":                        false,
		"a\nb":                    false,
		"a\n":                     false,
		"a\x00b":                  false,
		"a\x7fb":                  false,
		"\xff":                    false,
		"\xed\xa0\x80 surrogate":  false,
	} {
		raw := []byte(body)
		req, err := parseUnlockBody(raw)
		if (err == nil) != ok {
			t.Errorf("%.40q: %v", body, err)
		}
		if strings.Trim(string(raw), "\x00") != "" {
			t.Errorf("%.40q left the password in the request buffer", body)
		}
		if err == nil {
			req.Destroy()
		}
	}
}

func TestActivationDispatchRejectsUnsupportedRequestShapes(t *testing.T) {
	for _, request := range []struct{ method, target string }{
		{http.MethodGet, "/unlock/api/activate"},
		{http.MethodPost, "/unlock/api/activate?fixture=1"},
		{http.MethodPost, "/unlock/api/status"},
	} {
		t.Run(request.method+" "+request.target, func(t *testing.T) {
			server := &Server{}
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, httptest.NewRequest(request.method, request.target, nil))
			if recorder.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotFound)
			}
		})
	}
}

func TestRequestLengthIsCheckedBeforeReading(t *testing.T) {
	for length, want := range map[int64]int{-1: 411, 0: 411, MaxBodyBytes + 1: 413, 1 << 62: 413, 5: 400} {
		r := httptest.NewRequest(http.MethodPost, "/unlock/api/activate", strings.NewReader("abc"))
		r.Header.Set("Content-Type", BodyType)
		r.ContentLength = length
		if _, err := readUnlockRequest(r); err == nil || err.status != want {
			t.Errorf("length %d: %v", length, err)
		}
	}
}

func TestConnectionCountIsBoundedAndFreedOnce(t *testing.T) {
	l := &PeerListener{open: newConnectionCount()}
	var admitted []net.Conn
	for range MaxConnections {
		server, client := net.Pipe()
		defer client.Close()
		c, ok := admit(l.open, server)
		if !ok {
			t.Fatal("refused below the limit")
		}
		admitted = append(admitted, c)
	}
	extra, other := net.Pipe()
	defer other.Close()
	defer extra.Close()
	if _, ok := admit(l.open, extra); ok {
		t.Fatal("admitted above the limit")
	}
	_ = admitted[0].Close()
	_ = admitted[0].Close()
	if _, ok := admit(l.open, extra); !ok {
		t.Fatal("a closed connection kept its place")
	}
	if _, ok := admit(l.open, extra); ok {
		t.Fatal("closing twice freed two places")
	}
}

type fakeRunner struct {
	res cmdexec.Result
	err error
	got []string
}

func (f *fakeRunner) Run(_ context.Context, c cmdexec.Command) (cmdexec.Result, error) {
	f.got = append(f.got, strings.Join(c.Argv(), " "))
	return f.res, f.err
}
func (f *fakeRunner) RunSecret(context.Context, cmdexec.Command) (secret.Secret, cmdexec.Result, error) {
	panic("unused")
}
func (f *fakeRunner) RunRoot(context.Context, cmdexec.Privileged) (cmdexec.Result, error) {
	panic("the unlock API never escalates")
}

type nopLog struct{ lines []string }

func (n *nopLog) Notice(m string) { n.lines = append(n.lines, m) }

type recoveryRunner struct {
	fakeRunner
	started chan struct{}
	finish  chan struct{}
}

func (r *recoveryRunner) Run(ctx context.Context, command cmdexec.Command) (cmdexec.Result, error) {
	if command.Argv()[0] == "systemctl" {
		close(r.started)
		select {
		case <-r.finish:
			return cmdexec.Result{Code: 1}, nil
		case <-ctx.Done():
			return cmdexec.Result{}, ctx.Err()
		}
	}
	return r.fakeRunner.Run(ctx, command)
}

func TestUnlockKeepsSlotUntilLockedIdentityRecoveryFinishes(t *testing.T) {
	dir := t.TempDir()
	setup := filepath.Join(dir, "setup-state")
	if err := os.WriteFile(setup, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	log := &nopLog{}
	runner := &recoveryRunner{
		fakeRunner: fakeRunner{res: cmdexec.Result{
			Code: 71, Stdout: []byte("pre-transaction\ntransaction-started\nrolled-back\ncomplete\n"),
		}},
		started: make(chan struct{}),
		finish:  make(chan struct{}),
	}
	host := &Host{
		SetupState: syspath.MustAbs(setup), SecretReady: syspath.MustAbs(filepath.Join(dir, "ready")),
		NASSecrets: "nas-secrets", Systemctl: "systemctl", Runner: runner, Log: log,
	}
	throttle := NewThrottle()
	server := &Server{Host: host, Activator: host, Throttle: throttle}
	request := httptest.NewRequest(http.MethodPost, "https://nas.local/unlock/api/activate", strings.NewReader("test input"))
	request.Header.Set("Origin", "https://nas.local")
	request.Header.Set("Remote-User", "fixture")
	request.Header.Set("Remote-Groups", AdminGroup)
	request.Header.Set("Content-Type", BodyType)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.ServeHTTP(response, request)
	}()
	select {
	case <-runner.started:
	case <-done:
		t.Fatalf("request completed before restoring locked identity: HTTP %d", response.Code)
	case <-time.After(5 * time.Second):
		close(runner.finish)
		t.Fatal("recovery did not start")
	}
	later := time.Now().Add(FailureBackoffMax)
	if slot, err := throttle.Acquire(later); slot != nil || err == nil || err.status != http.StatusConflict {
		t.Error("a second attempt was admitted while identity recovery was running")
	}
	close(runner.finish)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not finish after recovery")
	}
	if response.Code != http.StatusInternalServerError || throttle.Busy() {
		t.Fatalf("recovery finished with HTTP %d and busy=%v", response.Code, throttle.Busy())
	}
	if !strings.Contains(strings.Join(log.lines, "\n"), "failed to restore locked identity services") {
		t.Fatal("the failed restart was not recorded")
	}
}

func TestActivatorMapsStatusesAndLogsOnlyTheTail(t *testing.T) {
	pw, _ := secret.NewKeePassPassword(secret.FromBytes([]byte("pw")))
	for _, c := range []struct {
		res  cmdexec.Result
		err  error
		want Outcome
	}{
		{cmdexec.Result{Code: 0, Stdout: []byte("pre-transaction\ntransaction-started\ncommitting\ncommitted\ncomplete\n")}, nil, Activated},
		{cmdexec.Result{Code: 75, Stdout: []byte("pre-transaction\ncomplete\n")}, nil, WrongPassword},
		{cmdexec.Result{Code: 1, Stdout: []byte("pre-transaction\ncomplete\n")}, nil, ActivationFailed},
		{cmdexec.Result{Code: 71, Stdout: []byte("pre-transaction\ntransaction-started\nrolled-back\ncomplete\n")}, nil, RolledBack},
		{cmdexec.Result{Code: 125, Stdout: []byte("pre-transaction\ntransaction-started\nrollback-incomplete\ncomplete\n")}, nil, RollbackIncomplete},
		{cmdexec.Result{Code: 125, Stdout: []byte("pre-transaction\ntransaction-started\ncommitting\ncommit-cleanup-failed\ncomplete\n")}, nil, CommitCleanupFailed},
		{cmdexec.Result{Code: 71, Stdout: []byte("pre-transaction\ntransaction-started\ncomplete\n")}, nil, RecoveryRequired},
		{cmdexec.Result{Code: 71, Stdout: []byte("pre-transaction\ntransaction-started\nrolled-back\n")}, nil, RecoveryRequired},
		{cmdexec.Result{Code: 71, Stdout: []byte("pre-transaction\ntransaction-started\nrolled-back\ncomplete\nextra\n")}, nil, RecoveryRequired},
		{cmdexec.Result{Code: 0, Stdout: []byte("pre-transaction\ntransaction-started\nrolled-back\ncomplete\n")}, nil, RecoveryRequired},
		{cmdexec.Result{Code: 71, Stdout: []byte("pre-transaction\ntransaction-started\ncommitting\ncommitted\ncomplete\n")}, nil, RecoveryRequired},
		{cmdexec.Result{Code: 143, Stdout: []byte("pre-transaction\ntransaction-started\nrolled-back\ncomplete\n")}, nil, RecoveryRequired},
		{cmdexec.Result{Code: 0}, nil, RecoveryRequired},
		{cmdexec.Result{Code: 125}, nil, RecoveryRequired},
		{cmdexec.Result{Code: 143}, context.DeadlineExceeded, TimedOut},
		{cmdexec.Result{Code: 143}, context.Canceled, RecoveryRequired},
	} {
		log := &nopLog{}
		h := &Host{NASSecrets: "nas-secrets", Runner: &fakeRunner{res: c.res, err: c.err}, Log: log}
		if got := h.Activate(context.Background(), pw); got.Outcome != c.want {
			t.Errorf("%+v -> %v", c.res, got.Outcome)
		}
	}
}

func FuzzParseUnlockBody(f *testing.F) {
	for _, s := range []string{"x", "é", "a\nb", "\xff"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		s := string(body)
		req, err := parseUnlockBody(body)
		if err != nil {
			return
		}
		defer req.Destroy()
		if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > secret.MaxLineRunes {
			t.Fatalf("accepted invalid password %q", s)
		}
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("accepted control character in %q", s)
			}
		}
	})
}
