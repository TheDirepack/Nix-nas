package main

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
	control := managedControl{systemctl: filepath.Join(dir, "systemctl"), journalctl: journal, unit: "x.service"}
	id := strings.Repeat("0a", 16)
	for path, script := range map[string]string{
		control.systemctl: "echo " + id,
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
