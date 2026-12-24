package main

import (
	"maps"
	"testing"
)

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
