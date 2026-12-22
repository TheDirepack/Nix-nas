package main

import (
	"errors"
	"maps"
	"testing"
)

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
