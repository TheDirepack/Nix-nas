package v2policy

import (
	"strings"
	"testing"
	"unicode"
)

func TestPath(t *testing.T) {
	for _, c := range []struct {
		value string
		want  PathFault
	}{
		{"/srv/data", PathOK},
		{"/", PathOK},
		{"", PathRelative},
		{"srv/data", PathRelative},
		{"./srv", PathRelative},
		{"/srv/../etc", PathUnclean},
		{"/srv/./data", PathUnclean},
		{"/srv//data", PathUnclean},
		{"/srv/data/", PathUnclean},
		{"/..", PathUnclean},
		{"/.", PathUnclean},
		{"/srv/..data", PathOK},
		{"/srv/data..", PathOK},
		{"/srv/a\x00b", PathControl},
		{"/srv/a\nb", PathControl},
		{"/srv/a\x7fb", PathControl},
		{"relative\x01", PathControl},
	} {
		if got := Path(c.value); got != c.want {
			t.Errorf("Path(%q) = %d, want %d", c.value, got, c.want)
		}
	}
}

func TestBeneath(t *testing.T) {
	for _, c := range []struct {
		root, path string
		want       bool
	}{
		{"/a/b", "/a/b", true},
		{"/a/b", "/a/b/c", true},
		{"/a/b", "/a/bc", false},
		{"/a/b", "/a/c", false},
		{"/a/b", "/a", false},
		{"/a/b", "/a/", false},
		{"/a/b/", "/a/b/c", true},
		{"/a/b/", "/a/b", false},
		{"/", "/x", true},
		{"/", "/", true},
		{"/", "x", false},
		{"", "/x", true},
		{"/x", "", false},
	} {
		if got := Beneath(c.root, c.path); got != c.want {
			t.Errorf("Beneath(%q, %q) = %v, want %v", c.root, c.path, got, c.want)
		}
	}
}

func TestContained(t *testing.T) {
	const root = "/var/lib/nas-control/apps/demo"
	for _, c := range []struct {
		value string
		want  PathFault
	}{
		{root + "/vm.yaml", PathOK},
		{root, PathOK},
		{root + "/../other/vm.yaml", PathUnclean},
		{"/var/lib/nas-control/apps/demo2/vm.yaml", PathOutside},
		{"/etc/passwd", PathOutside},
		{"vm.yaml", PathRelative},
		{root + "/a\x00", PathControl},
	} {
		if got := Contained(root, c.value); got != c.want {
			t.Errorf("Contained(%q) = %d, want %d", c.value, got, c.want)
		}
	}
}

func TestContains(t *testing.T) {
	list := []string{"a", "b"}
	for _, c := range []struct {
		name string
		want bool
	}{{"a", true}, {"b", true}, {"c", false}, {"", false}} {
		if got := Contains(list, c.name); got != c.want {
			t.Errorf("Contains(%q) = %v", c.name, got)
		}
	}
	if Contains(nil, "a") {
		t.Error("an empty list contains nothing")
	}
	if !Declared(nil, AccessCapability) || !Declared([]string{"admin"}, "admin") || Declared([]string{"admin"}, "other") {
		t.Error("Declared does not admit exactly the access capability and the listed ones")
	}
}

func TestRoute(t *testing.T) {
	for _, c := range []struct {
		raw, decoded string
		decodeOK     bool
		want         RouteFault
	}{
		{"/api/v1", "/api/v1", true, RouteOK},
		{"/a..b/.c/d.", "/a..b/.c/d.", true, RouteOK},
		{"/", "/", true, RouteOK},
		{"", "", true, RouteRelative},
		{"api", "api", true, RouteRelative},
		{"/a b", "/a b", true, RouteUnsafe},
		{"/a*", "/a*", true, RouteUnsafe},
		{"/a?x", "/a?x", true, RouteUnsafe},
		{"/a#x", "/a#x", true, RouteUnsafe},
		{"/a\\b", "/a\\b", true, RouteUnsafe},
		{"/a\tb", "/a\tb", true, RouteUnsafe},
		{"/a\x7f", "/a\x7f", true, RouteUnsafe},
		{"/a b", "/a b", true, RouteUnsafe},
		{"/a%zz", "", false, RouteEncoding},
		{"/a%ff", "/a\xff", false, RouteEncoding},
		{"/a%00", "/a\x00", true, RouteUnsafeDecoded},
		{"/a%5Cb", "/a\\b", true, RouteUnsafeDecoded},
		{"/{x}", "/{x}", true, RouteUnsafe},
		{"/a}", "/a}", true, RouteUnsafe},
		{"/a%7Bb%7D", "/a{b}", true, RouteUnsafeDecoded},
		{"/a%7db", "/a}b", true, RouteUnsafeDecoded},
		{"/a%2A", "/a*", true, RouteUnsafeDecoded},
		{"/a/../b", "/a/../b", true, RouteDot},
		{"/a/%2e%2e/b", "/a/../b", true, RouteDot},
		{"/a%2f..%2fb", "/a/../b", true, RouteDot},
		{"/a/.", "/a/.", true, RouteDot},
		{"/a/..", "/a/..", true, RouteDot},
		{"/./a", "/./a", true, RouteDot},
		{"/a/.b/..c/...", "/a/.b/..c/...", true, RouteOK},
	} {
		if got := Route(c.raw, c.decoded, c.decodeOK); got != c.want {
			t.Errorf("Route(%q, %q, %v) = %d, want %d", c.raw, c.decoded, c.decodeOK, got, c.want)
		}
	}
}

// The verified predicate works on bytes; it must agree with the rune-level
// rule it replaces for every code point and for stray lead bytes.
func TestUnsafeMatchesTheRuneRule(t *testing.T) {
	reference := func(s string) bool {
		return strings.IndexFunc(s, func(r rune) bool {
			return r < 0x20 || r == 0x7f || unicode.IsSpace(r) || strings.ContainsRune("*?#\\{}", r)
		}) >= 0
	}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xd800 && r < 0xe000 {
			continue
		}
		for _, s := range []string{"/a" + string(r) + "b", string(r), "/a" + string(r)} {
			if got := Unsafe(s); got != reference(s) {
				t.Fatalf("Unsafe(%q) = %v, want %v", s, got, reference(s))
			}
		}
	}
	for _, s := range []string{
		"\xc2", "\xe1\x9a", "\xe2\x80", "\xe2\x81", "\xe3\x80", "\xf0\xe2\x80\x80", "\xe1\xc2\x85", "\xe2\x80\x7f",
		"\xe2\x80\x8b", "\xe2\x80\xaa", "\xe2\x81\x9e", "\xe3\x80\x81", "\xe1\x9a\x81", "\xc2\x86", "\xff\xfe",
	} {
		if got := Unsafe(s); got != reference(s) {
			t.Errorf("Unsafe(%q) = %v, want %v", s, got, reference(s))
		}
	}
}

func TestDotSegment(t *testing.T) {
	for s, want := range map[string]bool{
		"": false, "/": false, ".": true, "..": true, "/.": true, "/..": true, "./": true, "../": true,
		"/a/./b": true, "/a/../b": true, "/a/.b": false, "/a/..b": false, "/a/b.": false, "/a/b..": false,
		"/a./b": false, "/a../b": false, "/...": false, "/.../": false, "a/.": true,
	} {
		if got := DotSegment(s); got != want {
			t.Errorf("DotSegment(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestReservedPrefixes(t *testing.T) {
	for path, want := range map[string]bool{
		"/outpost.goauthentik.io": true, "/outpost.goauthentik.io/x": true, "/outpost.goauthentik.iox": false,
		"/outpost.goauthentik": false, "/": false, "/x/outpost.goauthentik.io": false,
	} {
		if got := Outpost(path); got != want {
			t.Errorf("Outpost(%q) = %v, want %v", path, got, want)
		}
	}
	if !Reserved("/cockpit", "/cockpit/x", false) || Reserved("/cockpit", "/cockpit/x", true) ||
		Reserved("/cockpit", "/cockpitx", false) || !Reserved("/cockpit", "/cockpit", false) {
		t.Error("Reserved does not exempt exactly the owner")
	}
}

func TestRegister(t *testing.T) {
	for _, c := range []struct {
		registered []string
		canonical  string
		want       RegisterFault
	}{
		{nil, "/", RegisterOK},
		{nil, "/a", RegisterOK},
		{[]string{"/a"}, "/b", RegisterOK},
		{[]string{"/a"}, "/a/b", RegisterOK},
		{[]string{"/a"}, "/a", RegisterConflict},
		{[]string{"/"}, "/", RegisterConflict},
		{[]string{"/a"}, "/", RegisterOverlap},
		{[]string{"/"}, "/a", RegisterOverlap},
		{[]string{"/", "/b"}, "/a", RegisterOverlap},
	} {
		if got := Register(c.registered, c.canonical); got != c.want {
			t.Errorf("Register(%v, %q) = %d, want %d", c.registered, c.canonical, got, c.want)
		}
	}
}

func TestRouteAuth(t *testing.T) {
	listed := []string{"admin"}
	for _, c := range []struct {
		mode       string
		named      bool
		capability string
		want       AuthFault
	}{
		{"identity", true, "access", AuthOK},
		{"identity", true, "admin", AuthOK},
		{"identity", true, "other", AuthUndeclared},
		{"identity", false, "", AuthUndeclared},
		{"public", false, "", AuthOK},
		{"upstream", false, "", AuthOK},
		{"public", true, "access", AuthCapability},
		{"upstream", true, "admin", AuthCapability},
		{"", false, "", AuthMode},
		{"anonymous", false, "", AuthMode},
		{"Identity", true, "access", AuthMode},
	} {
		if got := RouteAuth(c.mode, c.named, c.capability, listed); got != c.want {
			t.Errorf("RouteAuth(%q, %v, %q) = %d, want %d", c.mode, c.named, c.capability, got, c.want)
		}
	}
}
