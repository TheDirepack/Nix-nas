package identityrule

import (
	"math"
	"strings"
	"testing"
	"time"
)

const device = "AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD-EEEEEEE-FFFFFFF-2222222-7777777"

func expect(t *testing.T, name string, accepts func(string) bool, good, bad []string) {
	t.Helper()
	for _, s := range good {
		if !accepts(s) {
			t.Errorf("%s refused %q", name, s)
		}
	}
	for _, s := range bad {
		if accepts(s) {
			t.Errorf("%s accepted %q", name, s)
		}
	}
}

func TestNames(t *testing.T) {
	expect(t, "Reserved", Reserved, []string{"akadmin", "nas-automation", "ak-outpost-1"}, []string{"alice", "akira", "Akadmin", ""})
	expect(t, "ValidKey", ValidKey, []string{"7", "a_B-9", strings.Repeat("k", 128)},
		[]string{"", ".", "..", "a/b", "a%2fb", "a?b", "é", strings.Repeat("k", 129)})
	expect(t, "ValidDevice", ValidDevice, []string{device},
		[]string{"", strings.ToLower(device), device + "-", strings.Replace(device, "-", "A", 1), strings.Replace(device, "A", "1", 1), strings.Replace(device, "A", "-", 1)})
	for _, user := range []string{"alice", "a.b-backup", "nas-x"} {
		if got, ok := ManagedFolder(FolderFor(user)); !ok || got != user {
			t.Errorf("ManagedFolder(%q) = %q, %v", FolderFor(user), got, ok)
		}
	}
	managed := func(s string) bool { _, ok := ManagedFolder(s); return ok }
	expect(t, "ManagedFolder", managed, nil, []string{"", "nas-backup", "nas--backup", "nas-../x-backup", "nas-a", "a-backup", "nas-1a-backup"})
}

func TestEndpointStaysOnThisMachine(t *testing.T) {
	for raw, want := range map[string]string{
		"http://127.0.0.1:1": "http://127.0.0.1:1", "http://127.0.0.1:65535/": "http://127.0.0.1:65535",
		"http://127.0.0.1:1021/identity/": "http://127.0.0.1:1021/identity",
	} {
		endpoint, ok := ParseEndpoint(raw)
		if !ok || endpoint.IsZero() || endpoint.String() != want || !strings.HasSuffix(want, endpoint.Path()) {
			t.Errorf("ParseEndpoint(%q) = %q, %v", raw, endpoint.String(), ok)
		}
	}
	parses := func(s string) bool { _, ok := ParseEndpoint(s); return ok }
	expect(t, "ParseEndpoint", parses, nil, []string{
		"", "http://127.0.0.1", "http://127.0.0.1:", "http://127.0.0.1:/x", "http://127.0.0.1:0", "http://127.0.0.1:080",
		"http://127.0.0.1:65536", "http://127.0.0.1:99999999999999999999", "http://127.0.0.1:80@evil.test/", "http://127.0.0.1.evil.test:80",
		"https://127.0.0.1:80", "http://localhost:80", "http://127.0.0.1:80/a?b", "http://127.0.0.1:80/a#b", "http://127.0.0.1:80/%2e", "http://127.0.0.1:80/a b",
	})
	for port, want := range map[int]bool{-1: false, 0: false, 1: true, 65535: true, 65536: false} {
		if endpoint, ok := LocalEndpoint(port); ok != want || endpoint.IsZero() == want {
			t.Errorf("LocalEndpoint(%d) = %v", port, ok)
		}
	}
	host := func(s string) bool { return ValidPublicHost(s) }
	expect(t, "ValidPublicHost", host, []string{"nas.local", "nas:8443", "10.0.0.1:1"},
		[]string{"", ".", "-a", ":1", "a:", "a:0", "a:65536", "a:1:2", "a/b", "u@a", "a b", strings.Repeat("a", 260)})
}

func TestRequestRules(t *testing.T) {
	previous := time.Duration(0)
	for attempt := 1; attempt <= 100; attempt++ {
		wait := Backoff(attempt)
		if wait < previous || wait < 250*time.Millisecond || wait > 2*time.Second {
			t.Fatalf("Backoff(%d) = %v after %v", attempt, wait, previous)
		}
		previous = wait
	}
	if Backoff(math.MinInt) != 250*time.Millisecond || Backoff(math.MaxInt) != 2*time.Second {
		t.Error("Backoff leaves its bounds")
	}
	for seconds, want := range map[int]time.Duration{math.MinInt: 250 * time.Millisecond, 0: 250 * time.Millisecond, 3: 3 * time.Second, math.MaxInt: 5 * time.Second} {
		if got := RetryAfter(seconds); got != want {
			t.Errorf("RetryAfter(%d) = %v", seconds, got)
		}
	}
	for status, want := range map[int]Outcome{100: Uncertain, 200: Accepted, 299: Accepted, 302: Uncertain, 400: Refused, 408: Uncertain, 409: Refused, 500: Uncertain, 0: Uncertain} {
		if got := Classify(status, false); got != want {
			t.Errorf("Classify(%d) = %v", status, got)
		}
		if read := Classify(status, true); read == Uncertain {
			t.Errorf("a read with status %d is uncertain", status)
		}
	}
	if MayResend(false, 1) || !MayResend(true, 1) || MayResend(true, MaxReadAttempts) {
		t.Error("MayResend is wrong")
	}
	if !Transient(503) || !Transient(429) || Transient(404) || Transient(600) {
		t.Error("Transient is wrong")
	}
}

func TestAccountRules(t *testing.T) {
	for _, tc := range []struct {
		active bool
		wanted Roles
		want   Roles
		ok     bool
	}{
		{true, Roles{}, Roles{User: true}, true},
		{true, Roles{Admin: true, Disabled: true}, Roles{Admin: true}, true},
		{true, Roles{Guest: true}, Roles{Guest: true}, true},
		{false, Roles{User: true, Guest: true}, Roles{Disabled: true}, true},
		{false, Roles{Admin: true}, Roles{}, false},
	} {
		if got, ok := Effective(tc.active, tc.wanted); got != tc.want || ok != tc.ok {
			t.Errorf("Effective(%v, %+v) = %+v, %v", tc.active, tc.wanted, got, ok)
		}
	}
	if AnotherAdministrator(nil, "a") || AnotherAdministrator([]string{"a"}, "a") || !AnotherAdministrator([]string{"a", "b"}, "a") {
		t.Error("AnotherAdministrator is wrong")
	}
	if !Cancellable("failed", []string{"complete", "failed"}) || Cancellable("running", nil) ||
		Cancellable("failed", []string{"complete", "manual-recovery-required"}) {
		t.Error("Cancellable is wrong")
	}
}

func TestOwnershipRules(t *testing.T) {
	if name, found := Foreign([]string{"a", "b", "c"}, []string{"a", "b"}, []string{"a"}); !found || name != "b" {
		t.Errorf("Foreign = %q, %v", name, found)
	}
	if _, found := Foreign([]string{"a", "c"}, []string{"a", "b"}, []string{"a"}); found {
		t.Error("an owned or new object counted as foreign")
	}
	lists := func(yes bool) []string {
		if yes {
			return []string{"x", "a"}
		}
		return []string{"x"}
	}
	for i := 0; i < 8; i++ {
		owned, observed, desired := i&1 != 0, i&2 != 0, i&4 != 0
		if got := MayDelete("a", lists(owned), lists(observed), lists(desired)); got != (owned && observed && !desired) {
			t.Errorf("MayDelete owned=%v observed=%v desired=%v = %v", owned, observed, desired, got)
		}
	}
	if !SharedExactly([]string{"me", "a"}, []string{"a"}, "me") || SharedExactly([]string{"me", "a", "b"}, []string{"a"}, "me") ||
		SharedExactly([]string{"me"}, []string{"a"}, "me") {
		t.Error("SharedExactly is wrong")
	}
}
