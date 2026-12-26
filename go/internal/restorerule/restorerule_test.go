package restorerule

import (
	"archive/tar"
	"testing"
)

func TestTypeFlags(t *testing.T) {
	if TypeReg != tar.TypeReg || TypeDir != tar.TypeDir {
		t.Fatal("type flags drifted from archive/tar")
	}
}

func TestMemberKey(t *testing.T) {
	for _, c := range []struct {
		name     string
		typeflag byte
		want     string
	}{
		{"payload/", TypeDir, "payload"}, {"payload", TypeDir, "payload"}, {"a/b/", TypeDir, "a/b"},
		{"a/", TypeReg, "a/"}, {"", TypeDir, ""}, {"//", TypeDir, "/"}, {"x", TypeReg, "x"},
	} {
		if got := MemberKey(c.name, c.typeflag); got != c.want {
			t.Errorf("MemberKey(%q, %q) = %q, want %q", c.name, c.typeflag, got, c.want)
		}
	}
}

func TestUniqueAndResolve(t *testing.T) {
	names := []string{"a", "b", "c"}
	if !Unique(names) || !Unique(nil) || Unique([]string{"a", "b", "a"}) || Unique([]string{"a", "a"}) {
		t.Fatal("Unique")
	}
	for i, name := range names {
		if idx, ok := Resolve(names, name); !ok || idx != i {
			t.Errorf("Resolve(%q) = %d, %v", name, idx, ok)
		}
	}
	for _, name := range []string{"", "d", "A", "a/", "payload/a"} {
		if idx, ok := Resolve(names, name); ok || idx != 0 {
			t.Errorf("Resolve(%q) = %d, %v", name, idx, ok)
		}
	}
	if _, ok := Resolve(nil, "a"); ok {
		t.Fatal("Resolve in an empty registry")
	}
}

func TestTopLevel(t *testing.T) {
	for _, c := range []struct {
		names []string
		want  bool
	}{
		{[]string{"manifest.json", "payload"}, true},
		{[]string{"payload", "manifest.json"}, true},
		{nil, false},
		{[]string{"payload"}, false},
		{[]string{"payload", "payload"}, false},
		{[]string{"manifest.json", "manifest.json"}, false},
		{[]string{"manifest.json", "other"}, false},
		{[]string{"manifest.json", "payload", "other"}, false},
	} {
		if got := TopLevel(c.names); got != c.want {
			t.Errorf("TopLevel(%v) = %v", c.names, got)
		}
	}
}

func TestFirstFailure(t *testing.T) {
	digests := []string{"x", "y", "z"}
	all := []bool{true, true, true}
	if got := FirstFailure(all, digests, []string{"x", "y", "z"}); got != -1 {
		t.Fatalf("verified bundle: %d", got)
	}
	if got := FirstFailure(nil, nil, nil); got != -1 {
		t.Fatalf("empty bundle: %d", got)
	}
	if got := FirstFailure(all, digests, []string{"x", "q", "z"}); got != 1 {
		t.Fatalf("digest mismatch: %d", got)
	}
	if got := FirstFailure([]bool{true, true, false}, digests, []string{"x", "y", "z"}); got != 2 {
		t.Fatalf("missing payload: %d", got)
	}
	if got := FirstFailure(all, digests, []string{"q", "y", "q"}); got != 0 {
		t.Fatalf("first of two mismatches: %d", got)
	}
}

func TestCompatibleVersion(t *testing.T) {
	for _, c := range []struct {
		producer, current string
		want              bool
	}{
		{"0.1.4", "0.1.5", true},
		{"0.1.4-rc1", "0.1.0", true},
		{"10.20.1", "10.20.0", true},
		{"0.1.4", "0.2.0", false},
		{"1.1.4", "0.1.4", false},
		{"0.1.4", "unknown", true},
		{"garbage", "unknown", true},
		{"garbage", "0.1.4", false},
		{"0.1.4", "garbage", false},
		{"0.1", "0.1.4", false},
		{"0.1.4", "0.1", false},
		{"01.1.4", "1.1.4", false},
		{".1.4", ".1.4", false},
		{"0..4", "0..4", false},
		{"0.1", "0.1", false},
		{"0", "0", false},
		{"", "", false},
		{"0x.1.4", "0x.1.4", false},
		{"0.1x.4", "0.1x.4", false},
	} {
		if got := CompatibleVersion(c.producer, c.current); got != c.want {
			t.Errorf("CompatibleVersion(%q, %q) = %v", c.producer, c.current, got)
		}
	}
}

func TestFormatAndPrune(t *testing.T) {
	if !SupportedFormat(1, 2, 1, 2) || SupportedFormat(2, 2, 1, 2) || SupportedFormat(0, 2, 1, 2) || SupportedFormat(1, 3, 1, 2) || SupportedFormat(1, 1, 1, 2) {
		t.Fatal("SupportedFormat")
	}
	for _, c := range []struct {
		index, retain   int64
		pinned, expired bool
		want            bool
	}{
		{0, 3, false, false, false},
		{2, 3, false, false, false},
		{3, 3, false, false, true},
		{0, 3, false, true, true},
		{9, 3, true, false, false},
		{0, 3, true, true, false},
		{0, 0, false, false, true},
	} {
		if got := Prune(c.index, c.retain, c.pinned, c.expired); got != c.want {
			t.Errorf("Prune(%+v) = %v", c, got)
		}
	}
}

func TestAdmission(t *testing.T) {
	for _, c := range []struct{ got, want any }{
		{Admit("nas", "nas", "nas", true, false, false, false), Restore},
		{Admit("nas", "", "nas", true, true, false, true), WrongHost},
		{Admit("nas", "nas", "other", true, true, false, true), WrongHost},
		{Admit("nas", "nas", "nas", false, false, false, true), Incomplete},
		{Admit("nas", "nas", "nas", false, true, true, false), SensitiveUnconfirmed},
		{Settled(PhaseCommitted), true}, {Settled(PhaseRollingBack), false}, {Settled("later"), false},
	} {
		if c.got != c.want {
			t.Errorf("%T: %v, want %v", c.got, c.got, c.want)
		}
	}
}
