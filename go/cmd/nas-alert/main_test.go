package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommand(t *testing.T) {
	status, got := http.StatusOK, []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var message struct{ Title, Message string }
		_ = json.NewDecoder(r.Body).Decode(&message)
		got = append(got, message.Title+"|"+message.Message)
		w.WriteHeader(status)
	}))
	defer server.Close()
	directory := t.TempDir()
	settings := map[string]string{
		"NAS_ALERT_QUEUE": filepath.Join(directory, "queue"), "NAS_ALERT_SECRETS": directory, "NAS_ALERT_NTFY_URL": server.URL,
		"NAS_ALERT_HOST": "nas", "NAS_ALERT_SETTINGS": filepath.Join(directory, "missing"),
	}
	for name, content := range map[string]string{"ntfy-topic": "t", "ntfy-admin-password": "p"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		args   string
		ntfy   int
		status int
		want   string
	}{
		{"Title,Text", 200, 0, "Title|Text (at "},
		{"Title", 200, 0, "Title|See journalctl on nas. (at "},
		{"--unit-failed,nas-doctor.service", 200, 0, "NAS health check failed: nas-doctor.service|The systemd unit nas-doctor.service failed on nas."},
		{"--test", 200, 0, "Test alert|Alerts of nas reach this device."},
		{"--test", 503, 1, "Test alert|"},
		{"Later", 503, 0, "Later|"},
		// The alerts go out even if the measurements fail.
		{"--watch", 200, 1, "Later|"},
		{"two\nlines", 200, 2, ""},
		{"", 200, 2, ""},
		{"--unit-failed", 200, 2, ""},
		{"--other", 200, 2, ""},
		{"a,b,c", 200, 2, ""},
	} {
		status, got = test.ntfy, nil
		var stderr strings.Builder
		if code := run(strings.Split(test.args, ","), func(name string) string { return settings[name] }, &stderr); code != test.status {
			t.Errorf("%q: status %d: %s", test.args, code, stderr.String())
		}
		if test.want == "" && got != nil || test.want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], test.want)) {
			t.Errorf("%q: %q", test.args, got)
		}
	}
}
