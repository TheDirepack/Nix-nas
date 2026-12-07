package syspath

import (
	"testing"
)

func TestAbs(t *testing.T) {
	a, err := NewAbs("/var/lib//nas/../nas/state")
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
	var zero Abs
	if !zero.IsZero() {
		t.Fatalf("expected zero Abs")
	}
	for _, bad := range []string{"", "relative/path", "/bad\x00path", "/bad\npath", "/bad\rpath"} {
		if _, err := NewAbs(bad); err == nil {
			t.Fatalf("NewAbs(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestNewAbsNoDotDot(t *testing.T) {
	a, err := NewAbsNoDotDot("/run/nas-unlock-api/unlock.sock")
	if err != nil {
		t.Fatalf("NewAbsNoDotDot valid: %v", err)
	}
	if a.String() != "/run/nas-unlock-api/unlock.sock" {
		t.Fatalf("unexpected path: %q", a.String())
	}
	for _, bad := range []string{"/run/../etc/passwd", "/..", "/a/..", "rel/path", "/bad\n"} {
		if _, err := NewAbsNoDotDot(bad); err == nil {
			t.Fatalf("NewAbsNoDotDot(%q) unexpectedly succeeded", bad)
		}
	}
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
	if !a.Overlaps(root) || !root.Overlaps(a) {
		t.Fatalf("expected root to overlap every path")
	}
}

func TestUnitAndTargetRegexValidation(t *testing.T) {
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

func TestAccountRegexValidation(t *testing.T) {
	for _, valid := range []string{"root", "_nas", "authentik", "nas-operations", "user.01_a"} {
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
