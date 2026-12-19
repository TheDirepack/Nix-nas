package syspath

import (
	"path"
	"strings"
	"testing"
)

func TestAbs(t *testing.T) {
	a, err := NewAbs("/var/lib/nas/state")
	if err != nil {
		t.Fatalf("NewAbs valid: %v", err)
	}
	if a.String() != "/var/lib/nas/state" || a.ArgString() != "/var/lib/nas/state" {
		t.Fatalf("unexpected Abs value: %q", a.String())
	}
	if a.IsZero() || a.IsRoot() {
		t.Fatalf("expected non-zero non-root Abs")
	}
	if a.Dir().String() != "/var/lib/nas" || a.Base() != "state" {
		t.Fatalf("Dir/Base mismatch: dir=%q base=%q", a.Dir().String(), a.Base())
	}
	root := MustAbs("/")
	if !root.IsRoot() || root.IsZero() {
		t.Fatalf("root properties failed")
	}
	if root.Dir() != root || root.Base() != "" || MustAbs("/etc").Dir() != root || MustAbs("/etc").Base() != "etc" {
		t.Fatalf("Dir or Base of the root and its children")
	}
	for _, odd := range []string{"/.a", "/..a", "/.../b", "/a.b", "/with space"} {
		if _, err := NewAbs(odd); err != nil {
			t.Fatalf("NewAbs(%q): %v", odd, err)
		}
	}
	var zero Abs
	if !zero.IsZero() {
		t.Fatalf("expected zero Abs")
	}
	for _, bad := range []string{"", "relative/path", "/bad\x00path", "/bad\npath", "/bad\rpath", "/tab\t", "/del\x7f",
		"//", "/a/", "/a//b", "/.", "/..", "/a/.", "/a/..", "/a/./b", "/run/../etc/passwd"} {
		if _, err := NewAbs(bad); err == nil {
			t.Fatalf("NewAbs(%q) unexpectedly succeeded", bad)
		}
	}
}

// FuzzAbs compares the verified path code with package path, and so also
// checks the byte lemmas Gobra takes from the language specification.
func FuzzAbs(f *testing.F) {
	for _, seed := range []string{"/", "/a", "/a/b", "/a//b", "/..", "/a/.", "/.a/b..c", "a", ""} {
		f.Add(seed, "n")
	}
	f.Fuzz(func(t *testing.T, s, n string) {
		a, err := NewAbs(s)
		control := strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
		if want := path.IsAbs(s) && path.Clean(s) == s && !control; (err == nil) != want {
			t.Fatalf("NewAbs(%q): %v", s, err)
		}
		if err != nil {
			return
		}
		if a.String() != s || a.Dir().String() != path.Dir(s) || (!a.IsRoot() && a.Base() != path.Base(s)) {
			t.Fatalf("%q: Dir %q, Base %q", s, a.Dir(), a.Base())
		}
		rebuilt, at := MustAbs("/"), 1
		for at < len(s) {
			part, next := a.Component(at)
			rebuilt, at = rebuilt.Join(part), next+1
		}
		if rebuilt != a {
			t.Fatalf("components of %q rebuild %q", s, rebuilt)
		}
		if name, err := NewName(n); err == nil && a.Join(name).String() != path.Join(s, n) {
			t.Fatalf("Join(%q, %q) = %q", s, n, a.Join(name))
		}
	})
}

func TestNameAndJoin(t *testing.T) {
	n := MustName("config.json")
	if n.String() != "config.json" {
		t.Fatalf("unexpected Name: %q", n.String())
	}
	joined := MustAbs("/etc").Join(n)
	if joined.String() != "/etc/config.json" {
		t.Fatalf("unexpected Join: %q", joined.String())
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a\x00b", "a\nb", "a\rb"} {
		if _, err := NewName(bad); err == nil {
			t.Fatalf("NewName(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestOverlaps(t *testing.T) {
	a := MustAbs("/var/lib/nas")
	b := MustAbs("/var/lib/nas/child")
	c := MustAbs("/var/lib/other")
	root := MustAbs("/")
	if !a.Overlaps(a) || !a.Overlaps(b) || !b.Overlaps(a) {
		t.Fatalf("expected overlap for equal and ancestor paths")
	}
	if a.Overlaps(c) || c.Overlaps(a) {
		t.Fatalf("unexpected overlap between siblings %s and %s", a, c)
	}
	for _, near := range []string{"/var/lib/nas2", "/var/lib/na", "/var/lib/nbs/child", "/var/lib/nas2/child"} {
		other := MustAbs(near)
		if a.Overlaps(other) || other.Overlaps(a) {
			t.Fatalf("%s must not overlap %s", a, other)
		}
	}
	if !a.Overlaps(root) || !root.Overlaps(a) {
		t.Fatalf("expected root to overlap every path")
	}
}

func TestUnitAndTargetValidation(t *testing.T) {
	for _, valid := range []string{
		"nas-secrets.service",
		"nas-unlock-api.socket",
		"syncthing@alice.service",
		"backup_sync:1.timer",
		"nas-dir.path",
		"nas-protected-services.target",
		"mnt-nas.mount",
	} {
		u, err := NewUnit(valid)
		if err != nil {
			t.Fatalf("NewUnit(%q) failed: %v", valid, err)
		}
		if u.String() != valid || u.ArgString() != valid {
			t.Fatalf("Unit mismatch for %q", valid)
		}
	}
	for _, bad := range []string{
		"",
		"-leading.service",
		"--option.service",
		".service",
		strings.Repeat("a", 248) + ".service",
		"nas-secrets",
		"nas-secrets.exe",
		"dir/nas-secrets.service",
		"nas secrets.service",
		"nas-secrets.service\n",
		"nas-secrets.target.extra",
	} {
		if _, err := NewUnit(bad); err == nil {
			t.Fatalf("NewUnit(%q) unexpectedly succeeded", bad)
		}
	}

	tgt, err := NewTarget("nas-protected-services.target")
	if err != nil {
		t.Fatalf("NewTarget valid: %v", err)
	}
	if tgt.String() != "nas-protected-services.target" || tgt.ArgString() != "nas-protected-services.target" || tgt.Unit().String() != "nas-protected-services.target" {
		t.Fatalf("unexpected Target: %q", tgt.String())
	}
	for _, bad := range []string{"nas-secrets.service", "-bad.target", "bad.target\n"} {
		if _, err := NewTarget(bad); err == nil {
			t.Fatalf("NewTarget(%q) unexpectedly succeeded", bad)
		}
	}
	_ = MustUnit("nas-secrets.service")
}

func TestAccountValidation(t *testing.T) {
	for _, valid := range []string{"root", "_nas", "authentik", "nas-operations", "user01_a"} {
		acc, err := NewAccount(valid)
		if err != nil {
			t.Fatalf("NewAccount(%q) failed: %v", valid, err)
		}
		if acc.String() != valid || acc.ArgString() != valid {
			t.Fatalf("Account mismatch for %q", valid)
		}
	}
	for _, bad := range []string{
		"",
		"-root",
		"1000",
		"owner.group",
		"root\n",
		".hidden",
		"0digitstart",
		"Upper",
		"has space",
		"has/slash",
		"toolong01234567890123456789012345",
	} {
		if _, err := NewAccount(bad); err == nil {
			t.Fatalf("NewAccount(%q) unexpectedly succeeded", bad)
		}
	}
	if MustAccount("root").String() != "root" {
		t.Fatalf("MustAccount failed")
	}
}

func TestMustConstructorsPanicOnInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		fn   func()
	}{
		{"MustAbs", func() { MustAbs("relative") }},
		{"MustName", func() { MustName("../bad") }},
		{"MustUnit", func() { MustUnit("-bad.service") }},
		{"MustAccount", func() { MustAccount("INVALID") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s did not panic on invalid input", tc.name)
				}
			}()
			tc.fn()
		})
	}
}

func TestNewRel(t *testing.T) {
	for _, good := range []string{"a", "payload/x", "a/.b/..c/...", "a b/c"} {
		if r, err := NewRel(good); err != nil || r.String() != good {
			t.Fatalf("NewRel(%q) = %v, %v", good, r, err)
		}
	}
	for _, bad := range []string{"", "/a", "a/", "a//b", ".", "..", "./a", "a/..", "a/./b", "a\x00b", "a\nb", "a\x7f"} {
		if _, err := NewRel(bad); err == nil {
			t.Fatalf("NewRel(%q) unexpectedly succeeded", bad)
		}
	}
}
