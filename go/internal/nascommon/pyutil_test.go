package nascommon

import (
	"math"
	"reflect"
	"testing"
)

func TestPySplitLinesAndStrip(t *testing.T) {
	cases := map[string][]string{
		"":            nil,
		"a\nb":        {"a", "b"},
		"a\r\nb\n":    {"a", "b"},
		"a\n\nb":      {"a", "", "b"},
		"a\rb":        {"a", "b"},
		"a\x0bb\x1cc": {"a", "b", "c"},
		"a b\u0085":   {"a", "b"},
	}
	for in, want := range cases {
		if got := PySplitLines(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
	if PyStrip("\x1f x \x1c") != "x" {
		t.Error("strip")
	}
}

func TestJSONLoads(t *testing.T) {
	if v, err := JSONLoads(" NaN\n"); err != nil || !math.IsNaN(v.(float64)) {
		t.Errorf("NaN: %v %v", v, err)
	}
	for _, bad := range []string{"", "{} x", "{", "\xff"} {
		if _, err := JSONLoads(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestReprAndTypeName(t *testing.T) {
	cases := map[string]any{
		"None": nil, "True": true, "'it'": "it", `"it's"`: "it's", "[1, 'a']": []any{1, "a"},
		"{'a': 1}": map[string]any{"a": 1}, "1.5": 1.5, "1e+16": 1e16, "1e-07": 1e-7, "100.0": 100.0, "'a\\nb'": "a\nb",
	}
	for want, in := range cases {
		if got := Repr(in); got != want {
			t.Errorf("%v: %q want %q", in, got, want)
		}
	}
	for want, in := range map[string]any{"dict": map[string]any{}, "list": []any{}, "str": "", "int": 1, "bool": false, "NoneType": nil, "float": 1.5} {
		if TypeName(in) != want {
			t.Errorf("%v: %s want %s", in, TypeName(in), want)
		}
	}
}

func TestMarshalIndentJSONIsDeterministic(t *testing.T) {
	got, err := MarshalIndentJSON(map[string]any{"b": []any{}, "a": map[string]any{"z": 1, "y": "<&>"}})
	want := "{\n  \"a\": {\n    \"y\": \"<&>\",\n    \"z\": 1\n  },\n  \"b\": []\n}\n"
	if err != nil || string(got) != want {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := MarshalIndentJSON(map[string]any{"n": math.NaN()}); err == nil {
		t.Fatal("NaN accepted")
	}
}
