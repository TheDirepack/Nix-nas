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

func TestMember(t *testing.T) {
	const limit = 100
	base := func() (int64, int64, int64, int64, bool, bool, byte, bool, int64, int64, int64) {
		return 1, 10, 0, 50, true, false, TypeReg, false, 5, 20, limit
	}
	cases := []struct {
		name   string
		mutate func(index, maxIndex, metadata, maxMetadata *int64, nameOK, duplicate *bool, typeflag *byte, sparse *bool, size, total *int64)
		want   MemberVerdict
	}{
		{"regular file", func(_, _, _, _ *int64, _, _ *bool, _ *byte, _ *bool, _, _ *int64) {}, MemberAdmitted},
		{"directory", func(_, _, _, _ *int64, _, _ *bool, f *byte, _ *bool, size, _ *int64) { *f, *size = TypeDir, 0 }, MemberAdmitted},
		{"last member", func(i, _, _, _ *int64, _, _ *bool, _ *byte, _ *bool, _, _ *int64) { *i = 10 }, MemberAdmitted},
		{"too many members", func(i, _, _, _ *int64, _, _ *bool, _ *byte, _ *bool, _, _ *int64) { *i = 11 }, TooManyMembers},
		{"metadata at limit", func(_, _, m, _ *int64, _, _ *bool, _ *byte, _ *bool, _, _ *int64) { *m = 50 }, MemberAdmitted},
		{"metadata too large", func(_, _, m, _ *int64, _, _ *bool, _ *byte, _ *bool, _, _ *int64) { *m = 51 }, MetadataTooLarge},
		{"unsafe name", func(_, _, _, _ *int64, ok, _ *bool, _ *byte, _ *bool, _, _ *int64) { *ok = false }, UnsafeName},
		{"duplicate", func(_, _, _, _ *int64, _, d *bool, _ *byte, _ *bool, _, _ *int64) { *d = true }, DuplicateMember},
		{"sparse", func(_, _, _, _ *int64, _, _ *bool, _ *byte, s *bool, _, _ *int64) { *s = true }, UnsupportedMember},
		{"size to the limit", func(_, _, _, _ *int64, _, _ *bool, _ *byte, _ *bool, s, _ *int64) { *s = 80 }, MemberAdmitted},
		{"size over the limit", func(_, _, _, _ *int64, _, _ *bool, _ *byte, _ *bool, s, _ *int64) { *s = 81 }, MemberTooLarge},
		{"negative size", func(_, _, _, _ *int64, _, _ *bool, _ *byte, _ *bool, s, _ *int64) { *s = -1 }, MemberTooLarge},
		{"name checked before duplicate", func(_, _, _, _ *int64, ok, d *bool, _ *byte, _ *bool, _, _ *int64) { *ok, *d = false, true }, UnsafeName},
		{"duplicate checked before type", func(_, _, _, _ *int64, _, d *bool, f *byte, _ *bool, _, _ *int64) { *d, *f = true, '2' }, DuplicateMember},
	}
	for _, c := range cases {
		index, maxIndex, metadata, maxMetadata, nameOK, duplicate, typeflag, sparse, size, total, limit := base()
		c.mutate(&index, &maxIndex, &metadata, &maxMetadata, &nameOK, &duplicate, &typeflag, &sparse, &size, &total)
		got, next := Member(index, maxIndex, metadata, maxMetadata, nameOK, duplicate, typeflag, sparse, size, total, limit)
		if got != c.want {
			t.Errorf("%s: verdict %d, want %d", c.name, got, c.want)
		}
		if want := total; got != MemberAdmitted && next != want || got == MemberAdmitted && next != total+size {
			t.Errorf("%s: total %d", c.name, next)
		}
	}
	// Everything the tar format can carry besides files and directories.
	for _, flag := range []byte{tar.TypeLink, tar.TypeSymlink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeCont, tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNUSparse, tar.TypeGNULongName, tar.TypeGNULongLink, 0, 'x'} {
		if got, _ := Member(1, 10, 0, 50, true, false, flag, false, 0, 0, limit); got != UnsupportedMember {
			t.Errorf("type %q: verdict %d", flag, got)
		}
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

func TestSameSet(t *testing.T) {
	for _, c := range []struct {
		expected, actual []string
		want             bool
	}{
		{nil, nil, true},
		{[]string{"a", "b"}, []string{"b", "a"}, true},
		{[]string{"a", "b"}, []string{"a"}, false},
		{[]string{"a"}, []string{"a", "b"}, false},
		{[]string{"a", "b"}, []string{"a", "c"}, false},
		{[]string{"a", "b"}, []string{"a", "a"}, false},
		{[]string{"a", "a"}, []string{"a", "b"}, false},
	} {
		if got := SameSet(c.expected, c.actual); got != c.want {
			t.Errorf("SameSet(%v, %v) = %v", c.expected, c.actual, got)
		}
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
