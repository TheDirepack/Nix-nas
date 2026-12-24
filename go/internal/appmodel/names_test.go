package appmodel

import (
	"strings"
	"testing"
)

func TestActivationRouteNameKeepsDistinctSocketPathsWithinKernelLimit(t *testing.T) {
	seen := map[string]bool{}
	for _, pair := range [][2]string{{"a", "b-c"}, {"a-b", "c"}, {strings.Repeat("a", 64), strings.Repeat("b", 64)}} {
		name, err := ActivationName(pair[0], pair[1])
		path := ActivationRoot + name + ".sock"
		if err != nil || len(path) > 107 || seen[path] {
			t.Fatalf("unexpected activation path for %q: %q, %v", pair, path, err)
		}
		seen[path] = true
	}
}
