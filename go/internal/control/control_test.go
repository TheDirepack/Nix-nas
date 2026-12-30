package control

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/editor"
)

func TestFailedApplyReportsItsCause(t *testing.T) {
	dir := t.TempDir()
	journal := filepath.Join(dir, "journalctl")
	control := Control{Systemctl: filepath.Join(dir, "systemctl"), journalctl: journal, unit: "x.service"}
	id := strings.Repeat("0a", 16)
	for path, script := range map[string]string{
		control.Systemctl: "echo " + id,
		journal:           `case "$*" in *` + id + `) printf 'Starting\nV2 reconcile failed: service "x": no source\nother\n';; esac`,
	} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if reason := control.failure(t.Context()); reason != `service "x": no source` {
		t.Fatalf("reason %q", reason)
	}
}

func TestStatusShowsTheContainersOfAComposeApplication(t *testing.T) {
	row := editor.Object{"effectiveMode": "always", "workloadKind": "daemon", "units": []editor.Object{
		{"unit": "nas-v2-a.target", "role": "owner"}, {"unit": "nas-v2-a-web.service", "role": "container"},
	}}
	enrichServiceStatus(row, map[string]map[string]string{
		"nas-v2-a.target":      {"LoadState": "loaded", "ActiveState": "active"},
		"nas-v2-a-web.service": {"LoadState": "loaded", "ActiveState": "failed"},
	}, "now")
	if row["stateLabel"] != "Failed" {
		raw, _ := json.Marshal(row)
		t.Fatalf("a dead container is hidden: %s", raw)
	}
}

func TestStatusNamesACredentialThatIsNotUsable(t *testing.T) {
	dir := t.TempDir()
	control := Control{ready: filepath.Join(dir, "ready")}
	path := filepath.Join(dir, "token")
	check := func(want string) {
		t.Helper()
		row := editor.Object{"requestedMode": "always", "problems": []string{"unit refused"},
			"credentials": []*editor.Credential{{ID: "app-token", Path: path}}}
		control.observeCredentials(row)
		problems := strings.Join(row["problems"].([]string), "\n")
		if want == "" && problems != "unit refused" || want != "" && !strings.HasPrefix(problems, `The credential "app-token" is `+want) {
			t.Errorf("want %q, got %q", want, problems)
		}
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check("locked; unlock the NAS")
	write(control.ready, "")
	check("missing: there is no file " + path)
	write(path, "")
	check("empty: " + path)
	write(path, "value")
	check("")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	check("not a file: " + path)
}

func TestMalformedStatusRows(t *testing.T) {
	for name, row := range map[string]editor.Object{
		"wrong list": {"id": "bad", "units": []string{"invalid"}},
		"wrong unit": {"id": "bad", "units": []editor.Object{{"unit": []int{1}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := statusUnitNames([]editor.Object{row}); err == nil {
				t.Fatal("collected invalid units")
			}
			if err := enrichServiceStatus(row, nil, ""); err == nil {
				t.Fatal("enriched invalid units")
			}
		})
	}
}
