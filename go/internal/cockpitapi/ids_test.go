package cockpitapi

import (
	"strings"
	"testing"
)

func TestIdentifierConstructors(t *testing.T) {
	hex := func(n int) string { return strings.Repeat("a", n) }
	for _, test := range []struct {
		name string
		make func(string) error
		ok   []string
		bad  []string
	}{
		{"job", func(s string) error { _, err := NewJobID(s); return err }, []string{hex(24)}, []string{"", hex(23), hex(25), strings.Repeat("A", 24), "../etc/passwd", strings.Repeat("g", 24), hex(23) + "\n"}},
		{"digest", func(s string) error { _, err := NewPlanDigest(s); return err }, []string{hex(64)}, []string{"", "bad", hex(63), strings.Repeat("A", 64), hex(65)}},
		{"capability", func(s string) error { _, err := NewCapability(s); return err }, []string{hex(48)}, []string{"", "short", hex(47), hex(49), strings.Repeat("F", 48)}},
		{"service", func(s string) error { _, err := NewServiceID(s); return err }, []string{"a", "grafana", "my-job-2", strings.Repeat("a", 64)}, []string{"", "BAD", "../escape", "1abc", "-a", "a_b", "a b", "a;b", strings.Repeat("a", 65), "copyparty;touch${IFS}/tmp/x", "a' OR '1'='1", "<script>alert(1)</script>", "a$(id)", "a`id`", "a|b", "a&b", "a\x00b", "a\nb", "..", "a/b", "%2e%2e"}},
		{"mode", func(s string) error { _, err := NewServiceMode(s); return err }, []string{"off", "on-demand", "always"}, []string{"", "sometimes", "ALWAYS", "enable"}},
		{"source operation", func(s string) error { _, err := NewSourceOperation(s); return err }, []string{"status", "diff", "log"}, []string{"pull", "rebuild", "pull-rebuild", "reset", "shell", ""}},
		{"update operation", func(s string) error { _, err := NewUpdateOperation(s); return err }, []string{"preview", "sync", "apply"}, []string{"reset", "diff", "", "Apply"}},
		{"note", func(s string) error { _, err := NewNote(s); return err }, []string{"fixed", strings.Repeat("é", 2048)}, []string{"", strings.Repeat("a", 2049), "a\x00b", "\xff"}},
		{"device", func(s string) error { _, err := NewDevice(s); return err }, []string{"/dev/disk/by-id/a"}, []string{"", "a\x00", strings.Repeat("a", 257)}},
		{"action", func(s string) error { _, err := NewActionName(s); return err }, []string{"protected-restart", "snapshot"}, []string{"", "reboot;x", "BAD", "../x"}},
	} {
		for _, good := range test.ok {
			if err := test.make(good); err != nil {
				t.Errorf("%s: %q rejected: %v", test.name, good, err)
			}
		}
		for _, bad := range test.bad {
			if err := test.make(bad); err == nil {
				t.Errorf("%s: %q accepted", test.name, bad)
			}
		}
	}
}

func TestDevicesAreBoundedAndUnique(t *testing.T) {
	if _, err := NewDevices([]string{"/dev/a", "/dev/a"}); err == nil || !strings.Contains(err.Error(), "duplicates") {
		t.Fatalf("duplicates: %v", err)
	}
	if _, err := NewDevices([]string{"/dev/a", ""}); err == nil {
		t.Fatal("empty device accepted")
	}
	many := make([]string, 257)
	for i := range many {
		many[i] = "/dev/" + strings.Repeat("a", i%200+1) + string(rune('a'+i%26)) + strings.Repeat("b", i/26)
	}
	if _, err := NewDevices(many); err == nil {
		t.Fatal("257 devices accepted")
	}
	devices, err := NewDevices([]string{"/dev/a", "/dev/b"})
	if err != nil || len(devices.Strings()) != 2 {
		t.Fatal(devices, err)
	}
	if empty, err := NewDevices(nil); err != nil || empty.Strings() == nil {
		t.Fatalf("empty list must be a non-nil list: %v %v", empty, err)
	}
}

func TestIdentifierErrorsNameTheInput(t *testing.T) {
	_, err := NewJobID("../etc/passwd")
	wantError(t, err, "Invalid first-start job identifier")
	_, err = NewServiceID("../escape")
	wantError(t, err, "service identifier")
	_, err = NewActionName("reboot;x")
	wantError(t, err, "invalid V2 job identifier")
	_, err = NewPlanDigest("bad")
	wantError(t, err, "plan digest")
}

func TestPeerPolicyAdmitsOnlyRootAndCaddy(t *testing.T) {
	policy := NewPeerPolicy(995, true)
	if _, ok := policy.Authorize(PeerCredential{}); ok {
		t.Fatal("missing peer credentials were treated as root")
	}
	for uid, want := range map[uint32]bool{0: true, 995: true, 1000: false, 994: false, 4294967295: false} {
		if _, ok := policy.Authorize(NewPeerCredential(uid)); ok != want {
			t.Errorf("uid %d: %v", uid, ok)
		}
	}
	noCaddy := NewPeerPolicy(995, false)
	if _, ok := noCaddy.Authorize(NewPeerCredential(995)); ok {
		t.Fatal("caddy uid admitted without a caddy account")
	}
	if _, ok := noCaddy.Authorize(NewPeerCredential(0)); !ok {
		t.Fatal("root refused")
	}
}

func TestOriginPermitted(t *testing.T) {
	for _, test := range []struct {
		host    string
		origins []string
		want    bool
	}{
		{"setup", nil, true},
		{"setup", []string{"https://setup"}, true},
		{"setup", []string{"https://SETUP"}, true},
		{"setup:443", []string{"https://setup"}, true},
		{"setup", []string{"https://setup:443"}, true},
		{"[2001:db8::1]:443", []string{"https://[2001:db8::1]"}, true},
		{"[2001:db8::443]", []string{"https://[2001:db8::443]"}, true},
		{"setup:8443", []string{"https://setup:8443"}, true},
		{"setup", []string{"https://untrusted.setup"}, false},
		{"setup", []string{"null"}, false},
		{"setup", []string{"http://setup"}, false},
		{"setup", []string{"https://setup.evil"}, false},
		{"setup", []string{"https://setup:8443"}, false},
		{"setup:443", []string{"https://setup:8443"}, false},
		{"setup:8443", []string{"https://setup"}, false},
		{"setup:8443", []string{"https://setup:8443:443"}, false},
		{"setup", []string{"https://setup/"}, false},
		{"setup", []string{"https://setup", "https://setup"}, false},
		{"", []string{"https://setup"}, false},
		{"set up", []string{"https://set up"}, false},
		{"setup:", []string{"https://setup"}, false},
		{"setup:44x", []string{"https://setup:44x"}, false},
		{"[]", []string{"https://[]"}, false},
		{"[zz]", []string{"https://[zz]"}, false},
	} {
		if got := OriginPermitted(test.host, test.origins); got != test.want {
			t.Errorf("host %q origins %q: %v", test.host, test.origins, got)
		}
	}
}

func TestValidSurrogateEscapes(t *testing.T) {
	for text, want := range map[string]bool{
		`{"a":"plain"}`:   true,
		`{"a":"😀"}`:       true,
		`{"a":"\\ud800"}`: true,
		`{"a":"\ud800"}`:  false,
		`{"a":"\udc00"}`:  false,
		`{"a":"\ud800A"}`: false,
		`{"a":"\ud800x"}`: false,
		`{"a":"\ud800𐀀"}`: false,
		`{"a":"é\n"}`:     true,
		`{"a":"\ud83d`:    false,
	} {
		if got := ValidSurrogateEscapes([]byte(text)); got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
}

func TestSameOriginPathAndRouteLabel(t *testing.T) {
	for url, want := range map[string]bool{"/shares/": true, "/": true, "//host/x": false, "https://x": false, "": false, "/bad\npath": false, "/bad\x7f": false} {
		if sameOriginPath(url) != want {
			t.Errorf("%q", url)
		}
	}
	capability := strings.Repeat("f", 48)
	for target, want := range map[string]string{
		"/setup/api/first-start/job?capability=" + capability: "/setup/api/first-start/job",
		"/setup/api/first-run#x":                              "/setup/api/first-run",
		"/setup/api/nope":                                     "unknown",
		"/secret/path/" + capability:                          "unknown",
	} {
		if got := routeLabel(target); got != want {
			t.Errorf("%q -> %q", target, got)
		}
	}
}
