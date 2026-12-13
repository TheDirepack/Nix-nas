package main

import (
	"cmp"
	"errors"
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
