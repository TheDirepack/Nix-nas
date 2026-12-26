package updaterule

import "testing"

func TestTagsAreRead(t *testing.T) {
	for tag, want := range map[string]Version{
		"1":              {Count: 1, Major: 1},
		"v2.4.1":         {Count: 3, Major: 2, Minor: 4, Patch: 1, V: true},
		"16-alpine":      {Count: 1, Major: 16, Ending: "-alpine"},
		"14-vectorchord": {Count: 1, Major: 14, Ending: "-vectorchord"},
		"2026.05.1":      {Count: 3, Major: 2026, Minor: 5, Patch: 1},
		"1.2.3.4_b":      {Count: 4, Major: 1, Minor: 2, Patch: 3, Build: 4, Ending: "_b"},
	} {
		if got, ok := ParseVersion(tag); !ok || got != want {
			t.Errorf("%q: %+v %v", tag, got, ok)
		}
	}
	for _, tag := range []string{"", "v", "latest", "1.", "1..2", "1.2.3.4.5", "1alpine", "9999999999", "sha-1"} {
		if got, ok := ParseVersion(tag); ok {
			t.Errorf("%q was read as %+v", tag, got)
		}
	}
}
