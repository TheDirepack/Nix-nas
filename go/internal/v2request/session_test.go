package v2request

import (
	"strings"
	"testing"
)

func TestValidSessionInstance(t *testing.T) {
	for _, value := range []string{"0", "example-123", strings.Repeat("z", 48)} {
		if !ValidSessionInstance(value) {
			t.Errorf("valid instance %q was rejected", value)
		}
	}
	for _, value := range []string{"", "-unit", "../outside", "a+b", "a@unit", "UPPER", strings.Repeat("x", 49)} {
		if ValidSessionInstance(value) {
			t.Errorf("unsafe instance %q was accepted", value)
		}
	}
}
