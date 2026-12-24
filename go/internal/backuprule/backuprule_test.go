package backuprule

import "testing"

func TestUnescapeMountField(t *testing.T) {
	for in, want := range map[string]string{
		`/mnt/usb\040disk`: "/mnt/usb disk", `a\011b\012c\134d`: "a\tb\nc\\d", `\351`: "\xe9",
		`\400`: `\400`, `\04`: `\04`, `\`: `\`, `\08x`: `\08x`, "plain": "plain",
	} {
		if got := UnescapeMountField(in); got != want {
			t.Errorf("UnescapeMountField(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUnderAndOnPool(t *testing.T) {
	for _, c := range []struct {
		p, root string
		want    bool
	}{{"/tank", "/tank", true}, {"/tank/x", "/tank", true}, {"/tankfoo", "/tank", false}, {"/x", "/", true}, {"/", "/tank", false}} {
		if Under(c.p, c.root) != c.want {
			t.Errorf("Under(%q, %q) != %v", c.p, c.root, c.want)
		}
	}
	if !OnPool("tank", "tank") || !OnPool("tank/a", "tank") || OnPool("tankfoo/a", "tank") || OnPool("vault/x", "tank") {
		t.Error("OnPool")
	}
}

func TestDecisions(t *testing.T) {
	if LocalLocation(true, false, false, true, true) != SamePool || LocalLocation(false, false, true, true, true) != Unverified ||
		LocalLocation(false, true, true, true, true) != SamePool || LocalLocation(false, true, false, true, true) != Volatile ||
		LocalLocation(false, true, false, false, true) != SystemDisk || LocalLocation(false, true, false, false, false) != OffPool {
		t.Error("LocalLocation")
	}
	if NetworkLocation(true) != ThisHost || NetworkLocation(false) != Network {
		t.Error("NetworkLocation")
	}
	for l := Unavailable; l <= ThisHost; l++ {
		if Independent(l) != (l == Network || l == OffPool) || Ready(l) != (l == Network || l == OffPool || l == SystemDisk) {
			t.Errorf("location %d", l)
		}
	}
}

func TestSnapshotNameGrammar(t *testing.T) {
	for name, want := range map[string]bool{
		"nas-v2-restic-1798000000000000000-4194304": true,
		"nas-v2-restic-1-1":                         true,
		"nas-v2-restic-":                            false,
		"nas-v2-restic-1":                           false,
		"nas-v2-restic-1-":                          false,
		"nas-v2-restic--1":                          false,
		"nas-v2-restic-01-1":                        false,
		"nas-v2-restic-1-1-1":                       false,
		"nas-v2-restic-1-1 ":                        false,
		"nas-v2-restic-keep":                        false,
		"nas-v2-restic-111111111111111111111-1":     false,
		"autosnap_2026-12-24_00:00:00_daily":        false,
	} {
		if SnapshotName(name) != want {
			t.Errorf("SnapshotName(%q) = %v", name, !want)
		}
		if got, ok := OwnSnapshot("tank/data@"+name, "tank/data"); ok != want || (ok && got != name) {
			t.Errorf("OwnSnapshot(%q) = %q, %v", name, got, ok)
		}
	}
	for _, reference := range []string{"tank/data/x@nas-v2-restic-1-1", "tank/data#nas-v2-restic-1-1", "tank/data", "tank@nas-v2-restic-1-1"} {
		if _, ok := OwnSnapshot(reference, "tank/data"); ok {
			t.Errorf("%q accepted", reference)
		}
	}
}
