package unitplan

import (
	"maps"
	"testing"
)

func TestReconcileSetWithoutPreservesMembership(t *testing.T) {
	original := Set{"keep": false, "first": true, "second": false}
	result := original.Without(Set{"first": false}, nil, Set{"second": true})
	if !maps.Equal(result, Set{"keep": false}) || len(original) != 3 {
		t.Fatalf("result %v, original %v", result, original)
	}
	if Set(nil).Without(original) != nil || (Set{}).Without(original) == nil {
		t.Fatal("nil and empty sets must remain distinct")
	}
}
