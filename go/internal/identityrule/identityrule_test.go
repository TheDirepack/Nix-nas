package identityrule

import (
	"math"
	"strings"
	"testing"
	"time"
)

const device = "AAAAAAA-BBBBBBX-CCCCCCC-DDDDDDR-EEEEEEE-FFFFFFL-2222222-7777777"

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

func TestDialAddress(t *testing.T) {
	expect(t, "DialAddress", DialAddress,
		[]string{"dynamic", "tcp://laptop", "tcp://a-1.example:22000", "tcp://10.0.0.5:1", "tcp://1.22.133.255", "quic://[2001:db8::1]:22000", "tcp://[fd00::5]", "tcp://[3fff::1]"},
		[]string{"", "Dynamic", "relay://a", "tcp://", "quic://", "tcp://:1", "tcp://Laptop", "tcp://localhost", "tcp://a.localhost:1", "tcp://a.", "tcp://a/b", "tcp://a:x",
			"tcp://1", "tcp://1.2", "tcp://1.2.3", "tcp://127.0.0.1", "tcp://0.0.0.1", "tcp://224.0.0.1", "tcp://169.254.0.1", "tcp://1.2.3.256", "tcp://1.2.3.04", "tcp://1.2.3.1x", "tcp://1.2.3.10x",
			"tcp://1.2.3.1234", "tcp://a.2.3.4", "tcp://1.2.3.", "tcp://[::1]", "tcp://[fe80::1]", "tcp://[ff02::1]", "tcp://[2001:db8::1", "tcp://[2001:db8::1]1", "tcp://[2001:db8::x]", "tcp://[2001:]", "tcp://[]"})
}

func TestValidGroup(t *testing.T) {
	expect(t, "ValidGroup", ValidGroup, []string{"nas_admin", "application.demo.access", "Family & friends", "équipe", strings.Repeat("g", 1024)},
		[]string{"", " ", "x|nas_admin", "staff, nas_admin", " nas_admin", "nas_admin ", "a\tb", "a\x7f", strings.Repeat("g", 1025)})
}

func TestDeviceOwner(t *testing.T) {
	for _, test := range []struct {
		claimants []string
		holder    string
		foreign   bool
		owner     string
	}{
		{[]string{"a"}, "", false, "a"}, {[]string{"a"}, "b", false, "a"}, {[]string{"a"}, "a", true, ""},
		{[]string{"a", "b"}, "b", false, "b"}, {[]string{"a", "b"}, "c", false, ""}, {[]string{"a", "b"}, "", false, ""}, {nil, "a", false, ""},
	} {
		if owner, ok := DeviceOwner(test.claimants, test.holder, test.foreign); owner != test.owner || ok != (test.owner != "") {
			t.Errorf("DeviceOwner(%v, %q, %v) = %q, %v", test.claimants, test.holder, test.foreign, owner, ok)
		}
	}
}

func TestInterruptedReconciliation(t *testing.T) {
	for _, c := range []struct {
		phase                      Phase
		generation, previous, next bool
		want                       Interrupted
	}{
		{Committed, true, false, false, AdoptCommitted}, {Committed, false, false, true, RefuseGeneration},
		{Prepared, true, true, false, ResumeInterrupted}, {Prepared, true, false, true, RefuseState},
		{Mutated, true, false, true, DropFinished}, {Mutated, true, false, false, RefuseState},
	} {
		if got := DecideInterrupted(c.phase, c.generation, c.previous, c.next); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
