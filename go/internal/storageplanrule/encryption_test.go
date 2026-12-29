package storageplanrule

import "testing"

func TestUnencryptedNamesTheFirstPlainDataset(t *testing.T) {
	for _, test := range []struct {
		values []string
		want   int
	}{
		{nil, -1}, {[]string{"aes-256-gcm"}, -1}, {[]string{"aes-256-gcm", "aes-128-gcm"}, -1},
		{[]string{"off"}, 0}, {[]string{"aes-256-gcm", "off", "off"}, 1}, {[]string{"aes-256-gcm", "-"}, 1}, {[]string{""}, 0},
	} {
		if got := Unencrypted(test.values); got != test.want {
			t.Errorf("Unencrypted(%q) = %d, want %d", test.values, got, test.want)
		}
	}
}
