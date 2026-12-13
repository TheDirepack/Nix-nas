package config

import "testing"

func TestNewEmail(t *testing.T) {
	for address, want := range map[string]bool{
		"admin@nas.example": true, "a@b": true, "ä@example": true,
		"": false, "@": false, "a@": false, "@b": false, "ab": false, "a@b@c": false,
		"a b@c": false, "a@b\n": false, "a\t@b": false, "a'@b": false, "a\"@b": false, `a\@b`: false, "a\x7f@b": false,
	} {
		if got, ok := newEmail(address); ok != want || (ok && got.String() != address) {
			t.Errorf("newEmail(%q) = %q, %v", address, got, ok)
		}
	}
}
