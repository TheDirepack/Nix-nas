package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"slices"
	"testing"
)

func TestFirstComparison(t *testing.T) {
	for _, values := range [][]int{nil, {0}, {0, 0, 0}, {-1, 1}, {0, 3, -1}, {0, 0, -5}} {
		if got, want := firstComparison(values...), cmp.Or(values...); got != want {
			t.Fatalf("firstComparison(%v) = %d, want %d", values, got, want)
		}
	}
}

func TestOutputPrefix(t *testing.T) {
	for _, size := range []int{0, 1, 3999, 4000, 4001} {
		for _, available := range []int{-1, 0, 1, 4000, maxEffectiveBytes} {
			if got, want := outputPrefix(size, available), min(size, max(0, available)); got != want {
				t.Fatalf("outputPrefix(%d, %d) = %d, want %d", size, available, got, want)
			}
		}
	}
}

type cleanupFailure struct{ err error }

func (c cleanupFailure) Close() error { return c.err }

func TestCloseIntoRetainsBothErrors(t *testing.T) {
	operation, closeErr := errors.New("operation"), errors.New("close")
	for _, initial := range []error{nil, operation} {
		for _, failure := range []error{nil, closeErr} {
			got := initial
			closeInto(&got, cleanupFailure{failure})
			if errors.Is(got, operation) != (initial != nil) || errors.Is(got, closeErr) != (failure != nil) {
				t.Fatalf("closeInto(%v, %v) returned %v", initial, failure, got)
			}
		}
	}
}

func TestSortedKeysPreserveEmptyResultsAndOrder(t *testing.T) {
	if sortedStringKeys(nil) != nil || sortedFileNames(map[string][]byte{}) != nil ||
		sortedSetKeys(nil) != nil || sortedRawKeys(nil) != nil {
		t.Fatal("empty key collection must retain the nil slice returned by slices.Sorted")
	}
	if (reconcileSet{}).sorted() == nil {
		t.Fatal("empty reconcile lists must serialize as arrays")
	}
	want := []string{"a", "aa", "z"}
	for name, keys := range map[string][]string{
		"strings": sortedStringKeys(map[string]string{"z": "", "aa": "a", "a": "z"}),
		"files":   sortedFileNames(map[string][]byte{"z": nil, "aa": nil, "a": nil}),
		"set":     sortedSetKeys(map[string]bool{"z": false, "aa": true, "a": false}),
		"raw":     sortedRawKeys(map[string]json.RawMessage{"z": nil, "aa": nil, "a": nil}),
	} {
		if !slices.Equal(keys, want) {
			t.Errorf("%s: got %v, want %v", name, keys, want)
		}
	}
}

func TestReconcileSetCloneAndEquality(t *testing.T) {
	cases := []reconcileSet{nil, {}, {"a": false}, {"b": false}, {"a": true}, {"a": true, "b": false}}
	for _, a := range cases {
		for _, b := range cases {
			if a.equal(b) != maps.Equal(a, b) {
				t.Errorf("equality differs for %v and %v", a, b)
			}
		}
		clone := a.clone()
		if (clone == nil) != (a == nil) || !maps.Equal(a, clone) {
			t.Fatalf("clone of %#v: %#v", a, clone)
		}
		if clone != nil {
			clone["extra"] = true
			if a["extra"] {
				t.Fatal("clone shares original map")
			}
		}
	}
}

func TestCompareIntMatchesStandardOrder(t *testing.T) {
	values := []int{math.MinInt, -1, 0, 1, math.MaxInt}
	for _, a := range values {
		for _, b := range values {
			if got, want := compareInt(a, b), cmp.Compare(a, b); got != want {
				t.Fatalf("compareInt(%d,%d) = %d, want %d", a, b, got, want)
			}
		}
	}
}

func TestReconcileSetWithoutPreservesMembership(t *testing.T) {
	original := reconcileSet{"keep": false, "first": true, "second": false}
	result := original.without(reconcileSet{"first": false}, nil, reconcileSet{"second": true})
	if !maps.Equal(result, reconcileSet{"keep": false}) || len(original) != 3 {
		t.Fatalf("result %v, original %v", result, original)
	}
	if reconcileSet(nil).without(original) != nil || (reconcileSet{}).without(original) == nil {
		t.Fatal("nil and empty sets must remain distinct")
	}
}

func TestSortedIndicesKeepsEqualKeysInInputOrder(t *testing.T) {
	for _, keys := range [][]string{nil, {"a"}, {"z", "a", "z", "b", "a"}, {"a", "a", "a"}} {
		order := sortedIndices(len(keys), func(i, j int) int { return cmp.Compare(keys[i], keys[j]) })
		want := make([]int, len(keys))
		for i := range want {
			want[i] = i
		}
		slices.SortFunc(want, func(i, j int) int { return cmp.Or(cmp.Compare(keys[i], keys[j]), cmp.Compare(i, j)) })
		if !slices.Equal(order, want) {
			t.Fatalf("sortedIndices(%v) = %v, want %v", keys, order, want)
		}
	}
}
