package v2request

import "testing"

func TestSafeDirectiveValue(t *testing.T) {
	for _, value := range []string{"", "normal header", "\t123", "réseau"} {
		if !SafeDirectiveValue(value) {
			t.Errorf("safe directive value %q was rejected", value)
		}
	}
	for _, value := range []string{"\x00start", "middle\nsuffix", "end\r"} {
		if SafeDirectiveValue(value) {
			t.Errorf("directive value %q was accepted", value)
		}
	}
}
