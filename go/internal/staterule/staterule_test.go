package staterule

import (
	"strings"
	"testing"
)

func TestValidMemberName(t *testing.T) {
	long := strings.Repeat("a", MaxComponentBytes)
	for _, good := range []string{"manifest.json", "payload/x", "payload/" + long, "a/.b/..c", "é"} {
		if !ValidMemberName(good) {
			t.Fatalf("ValidMemberName(%q) = false", good)
		}
	}
	bad := []string{
		"", ".", "..", "/a", "a/", "a//b", "./a", "a/../b", "a/.", "a\x00", "a\nb", "a\x7f",
		long + "a", "payload/" + long + "a", strings.Repeat("a/", MaxMemberNameBytes/2) + "a", "\xff",
	}
	for _, name := range bad {
		if ValidMemberName(name) {
			t.Fatalf("ValidMemberName(%q) = true", name)
		}
	}
}

func TestIdentifiers(t *testing.T) {
	if !LowerHex("0123456789abcdef", 16) || LowerHex("0123456789ABCDEF", 16) || LowerHex("ab", 3) {
		t.Fatal("LowerHex")
	}
	for name, want := range map[string]bool{
		"a": true, "networkmanager": true, "a-0": true, "": false, "0a": false, "-a": false, "A": false,
		"a_b": false, "a/b": false, strings.Repeat("a", 64): true, strings.Repeat("a", 65): false,
	} {
		if ValidAuthorityName(name) != want {
			t.Fatalf("ValidAuthorityName(%q) != %v", name, want)
		}
	}
}

func TestArithmetic(t *testing.T) {
	if limit := StreamLimit(MaxArchiveMembers, MaxArchiveBytes, MaxMetadataBytes); limit <= MaxArchiveBytes {
		t.Fatalf("StreamLimit = %d", limit)
	}
	if total, ok := Admit(10, 5, 15); !ok || total != 15 {
		t.Fatalf("Admit(10, 5, 15) = %d, %v", total, ok)
	}
	for _, size := range []int64{-1, 6, 1<<63 - 1} {
		if total, ok := Admit(10, size, 15); ok || total != 10 {
			t.Fatalf("Admit(10, %d, 15) = %d, %v", size, total, ok)
		}
	}
	if got := RestoreSpace(10, 1<<62, 0); got != 1<<63-1 {
		t.Fatalf("RestoreSpace saturates: %d", got)
	}
	if got := RestoreSpace(10, 2, 100); got != 100 {
		t.Fatalf("RestoreSpace floor: %d", got)
	}
	if got := RestoreSpace(10, -5, 0); got != 10 {
		t.Fatalf("RestoreSpace negative bundle: %d", got)
	}
	if got := RestoreSpace(10, 2, 0); got != 16 {
		t.Fatalf("RestoreSpace sum: %d", got)
	}
	for _, c := range [][3]int64{{0, 4096, 0}, {1, 4096, 1}, {4096, 4096, 1}, {4097, 4096, 2}} {
		if got := Blocks(c[0], c[1]); got != c[2] {
			t.Fatalf("Blocks(%d, %d) = %d", c[0], c[1], got)
		}
	}
}
