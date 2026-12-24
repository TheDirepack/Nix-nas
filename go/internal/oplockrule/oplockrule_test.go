package oplockrule

import (
	"reflect"
	"sort"
	"testing"
)

var allClasses = []string{"appliance", "first-start", "identity", "network", "runtime", "secrets", "state", "storage", "update"}

func TestClassesSortedAndKnown(t *testing.T) {
	got := Classes()
	if !reflect.DeepEqual(got, allClasses) || !sort.StringsAreSorted(got) || len(got) != ClassCount {
		t.Fatalf("Classes() = %v", got)
	}
	for _, name := range got {
		if !Known(name) {
			t.Errorf("Known(%q) = false", name)
		}
	}
	for _, name := range []string{"", "Appliance", "appliance ", "applianc", "all", "network\n"} {
		if Known(name) {
			t.Errorf("Known(%q) = true", name)
		}
	}
}

func TestNormalize(t *testing.T) {
	tests := []struct {
		name    string
		in      []string
		want    []string
		status  Status
		at      int
		message string
	}{
		{name: "single", in: []string{"storage"}, want: []string{"storage"}},
		{name: "sorted and deduplicated", in: []string{"update", "network", "update", "appliance", "network"}, want: []string{"appliance", "network", "update"}},
		{name: "every class", in: []string{"update", "storage", "state", "secrets", "runtime", "network", "identity", "first-start", "appliance"}, want: allClasses},
		{name: "empty", in: nil, status: ClassesEmpty},
		{name: "empty slice", in: []string{}, status: ClassesEmpty},
		{name: "unknown first", in: []string{"bogus", "network"}, status: ClassesUnknown, at: 0},
		{name: "unknown after valid", in: []string{"network", "storage", "bogus", "alsobogus"}, status: ClassesUnknown, at: 2},
		{name: "case sensitive", in: []string{"Network"}, status: ClassesUnknown, at: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, status, at := Normalize(tc.in)
			if status != tc.status || at != tc.at || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Normalize(%v) = %v, %v, %d; want %v, %v, %d", tc.in, got, status, at, tc.want, tc.status, tc.at)
			}
		})
	}
}

func TestTokenValid(t *testing.T) {
	tests := []struct {
		token string
		want  bool
	}{
		{"0123456789abcdef0123456789abcdef", true},
		{"ffffffffffffffffffffffffffffffff", true},
		{"00000000000000000000000000000000", true},
		{"", false},
		{"0123456789abcdef0123456789abcde", false},
		{"0123456789abcdef0123456789abcdef0", false},
		{"0123456789ABCDEF0123456789abcdef", false},
		{"0123456789abcdeg0123456789abcdef", false},
		{"0123456789abcdef0123456789abcde/", false},
		{"0123456789abcdef0123456789abcde:", false},
		{"0123456789abcdef0123456789abcde`", false},
		{"0123456789abcdef0123456789abcde\n", false},
		{"0123456789abcdef0123456789abcd é", false},
	}
	for _, tc := range tests {
		if got := TokenValid(tc.token); got != tc.want {
			t.Errorf("TokenValid(%q) = %v", tc.token, got)
		}
	}
}

func TestCovers(t *testing.T) {
	tests := []struct {
		name            string
		held, requested []string
		want            bool
	}{
		{"appliance covers anything", []string{"appliance"}, []string{"storage", "update"}, true},
		{"appliance among others", []string{"network", "appliance"}, []string{"storage"}, true},
		{"exact", []string{"storage"}, []string{"storage"}, true},
		{"superset", []string{"network", "storage", "update"}, []string{"update", "storage"}, true},
		{"missing one", []string{"network", "storage"}, []string{"storage", "update"}, false},
		{"missing all", []string{"network"}, []string{"update"}, false},
		{"empty held", nil, []string{"update"}, false},
		{"empty requested", []string{"network"}, nil, true},
		{"both empty", nil, nil, true},
		{"requested appliance not held", []string{"storage"}, []string{"appliance"}, false},
		{"requested appliance held", []string{"appliance"}, []string{"appliance"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Covers(tc.held, tc.requested); got != tc.want {
				t.Fatalf("Covers(%v, %v) = %v", tc.held, tc.requested, got)
			}
		})
	}
}

func TestAdmit(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	const other = "fedcba9876543210fedcba9876543210"
	held := []string{"storage"}
	requested := []string{"storage"}
	tests := []struct {
		name      string
		lockHeld  bool
		record    string
		token     string
		held      []string
		heldOK    bool
		requested []string
		want      Verdict
	}{
		{"admitted", true, token, token, held, true, requested, Admitted},
		{"appliance holder", true, token, token, []string{"appliance"}, true, []string{"update"}, Admitted},
		{"malformed token wins over everything", false, "", "short", nil, false, requested, TokenMalformed},
		{"uppercase token", true, "0123456789ABCDEF0123456789ABCDEF", "0123456789ABCDEF0123456789ABCDEF", held, true, requested, TokenMalformed},
		{"malformed even when record equals it", true, "short", "short", held, true, requested, TokenMalformed},
		{"lock free", false, token, token, held, true, requested, LockNotHeld},
		{"lock free beats mismatch", false, other, token, held, true, requested, LockNotHeld},
		{"record token mismatch", true, other, token, held, true, requested, OtherOwner},
		{"record token absent", true, "", token, held, true, requested, OtherOwner},
		{"mismatch beats cover", true, other, token, nil, false, requested, OtherOwner},
		{"classes malformed", true, token, token, held, false, requested, NotCovered},
		{"malformed classes cannot cover via appliance", true, token, token, []string{"appliance"}, false, requested, NotCovered},
		{"not covered", true, token, token, held, true, []string{"storage", "update"}, NotCovered},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Admit(tc.lockHeld, tc.record, tc.token, tc.token, tc.held, tc.heldOK, tc.requested); got != tc.want {
				t.Fatalf("Admit = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTrustedRoot(t *testing.T) {
	const gid = 987
	tests := []struct {
		name                          string
		uid, gid, mode, wantUID, want uint32
		ok                            bool
	}{
		{"tmpfiles directory", 0, gid, 0o2770, 0, gid, true},
		{"other owner", 1000, gid, 0o2770, 0, gid, false},
		{"other group", 0, 100, 0o2770, 0, gid, false},
		{"no setgid", 0, gid, 0o770, 0, gid, false},
		{"group readable only", 0, gid, 0o2750, 0, gid, false},
		{"other access", 0, gid, 0o2777, 0, gid, false},
		{"sticky", 0, gid, 0o3770, 0, gid, false},
		{"test owner", 1000, 1000, 0o2770, 1000, 1000, true},
	}
	for _, tc := range tests {
		if got := TrustedRoot(tc.uid, tc.gid, tc.mode, tc.wantUID, tc.want); got != tc.ok {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestOverrideAllowed(t *testing.T) {
	for _, tc := range []struct {
		euid int
		mode bool
		want bool
	}{{0, false, false}, {0, true, true}, {1000, false, true}, {1000, true, true}} {
		if got := OverrideAllowed(tc.euid, tc.mode); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}
