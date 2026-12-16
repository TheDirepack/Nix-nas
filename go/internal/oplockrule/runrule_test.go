package oplockrule

import (
	"reflect"
	"strings"
	"testing"
)

func TestDecide(t *testing.T) {
	tests := []struct {
		name                                                          string
		validate, rawCommand, tokenPresent, actionGiven, commandGiven bool
		want                                                          Plan
	}{
		{"validate with command", true, true, true, true, true, PlanCommandNotAllowed},
		{"validate with command and no token", true, true, false, false, false, PlanCommandNotAllowed},
		{"validate without parent", true, false, false, true, true, PlanNoParent},
		{"validate", true, false, true, false, false, PlanValidate},
		{"launch without action", false, false, false, false, true, PlanNeedAction},
		{"launch without action even with token", false, true, true, false, true, PlanNeedAction},
		{"launch without command", false, false, false, true, false, PlanNeedCommand},
		{"launch with token inherits", false, true, true, true, true, PlanInherit},
		{"launch without token acquires", false, true, false, true, true, PlanAcquire},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Decide(tc.validate, tc.rawCommand, tc.tokenPresent, tc.actionGiven, tc.commandGiven); got != tc.want {
				t.Fatalf("Decide = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReplaceEnv(t *testing.T) {
	const key = "NAS_OPERATION_COORDINATION_TOKEN"
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"empty", nil, []string{key + "=v"}},
		{"absent", []string{"A=1", "B=2"}, []string{"A=1", "B=2", key + "=v"}},
		{"replaced", []string{"A=1", key + "=old", "B=2"}, []string{"A=1", "B=2", key + "=v"}},
		{"every repeat removed", []string{key + "=a", "A=1", key + "=b"}, []string{"A=1", key + "=v"}},
		{"empty value entry removed", []string{key + "="}, []string{key + "=v"}},
		{"longer key kept", []string{key + "_X=1", "X" + key + "=2"}, []string{key + "_X=1", "X" + key + "=2", key + "=v"}},
		{"bare key kept", []string{key}, []string{key, key + "=v"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := append([]string(nil), tc.in...)
			if got := ReplaceEnv(tc.in, key, "v"); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ReplaceEnv = %v, want %v", got, tc.want)
			}
			if !reflect.DeepEqual(tc.in, before) {
				t.Fatalf("input mutated: %v", tc.in)
			}
		})
	}
}

func TestSearchPath(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want string
	}{
		{"default", nil, DefaultPath},
		{"no PATH entry", []string{"HOME=/root", "XPATH=/x", "PATHX=/y"}, DefaultPath},
		{"entry", []string{"HOME=/root", "PATH=/opt/bin:/usr/bin"}, "/opt/bin:/usr/bin"},
		{"last entry wins", []string{"PATH=/a", "X=1", "PATH=/b", "Y=2"}, "/b"},
		{"empty PATH is kept", []string{"PATH="}, ""},
		{"empty last overrides", []string{"PATH=/a", "PATH="}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SearchPath(tc.in); got != tc.want {
				t.Fatalf("SearchPath = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestHasSlash(t *testing.T) {
	for name, want := range map[string]bool{"": false, "ls": false, "./ls": true, "/bin/ls": true, "a/": true, "a\\b": false} {
		if got := HasSlash(name); got != want {
			t.Errorf("HasSlash(%q) = %v", name, got)
		}
	}
}

func TestCandidates(t *testing.T) {
	tests := []struct {
		name       string
		command    string
		env        []string
		want       []string
		wantDirect bool
	}{
		{"slash ignores PATH", "./tool", []string{"PATH=/evil"}, []string{"./tool"}, true},
		{"absolute ignores PATH", "/bin/true", nil, []string{"/bin/true"}, true},
		{"default path", "true", nil, []string{"/bin/true", "/usr/bin/true"}, false},
		{"own PATH only", "true", []string{"PATH=/a:/b"}, []string{"/a/true", "/b/true"}, false},
		{"empty element is current directory", "true", []string{"PATH=/a::/b"}, []string{"/a/true", "./true", "/b/true"}, false},
		{"empty PATH is current directory", "true", []string{"PATH="}, []string{"./true"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, direct := Candidates(tc.command, tc.env)
			if direct != tc.wantDirect || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Candidates = %v, %v; want %v, %v", got, direct, tc.want, tc.wantDirect)
			}
			for _, candidate := range got {
				if !tc.wantDirect && !strings.HasSuffix(candidate, "/"+tc.command) {
					t.Errorf("candidate %q does not end in the command", candidate)
				}
			}
		})
	}
}
