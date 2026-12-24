package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/podman"
)

func TestProjectionValidatorsCLI(t *testing.T) {
	root := t.TempDir()
	validator := writeProjectionTestTool(t, `
case "$1" in
 validate) test "$3" = "$PWD/Caddyfile" && test -s caddy-managed.conf && test -d "$XDG_DATA_HOME" && test -d "$XDG_CONFIG_HOME" ;;
 verify) test -s "$2" && test -s "$3" ;;
 --dryrun) test -s "$QUADLET_UNIT_DIRS/app.container" ;;
 */domain.xml) test -s "$1" ;;
 *) test -s "$QUADLET_UNIT_DIRS/app.container" && printf '[Service]\n' > "$1/app.service" ;;
esac
`)
	policy := writeProjectionFixture(t, root, "probes", "respond /health 200\n")
	projectionOutput(t, 0, "(nas_v2_managed_paths) {}", "caddy-validate", "--binary", validator, "--proxy-policy", policy)
	projectionOutput(t, 1, "invalid", "caddy-validate", "--binary", validator, "--proxy-policy", policy, "--lan-host", "invalid host")
	projectionOutput(t, 0, "<domain/>", "vm-validate", "--binary", validator)
	projectionOutput(t, 1, "<domain/>", "vm-validate", "--binary", "relative")
	files := map[string][]byte{"units/app.target": []byte("[Unit]\n"), "containers/app.container": []byte("[Container]\n"), "vm/demo.xml": []byte("<domain/>")}
	encode := func() string {
		raw, err := json.Marshal(files)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	args := []string{"systemd-validate", "--analyzer", validator, "--quadlet", validator, "--libvirt", validator}
	projectionOutput(t, 0, encode(), args...)
	projectionOutput(t, 0, encode(), "systemd-validate", "--quadlet-only", "--quadlet", validator)
	projectionOutput(t, 1, encode(), "systemd-validate")
	files["units/app.service"] = []byte("[Service]\n")
	if diag := projectionOutput(t, 1, encode(), args...); !strings.Contains(diag, "conflicts") {
		t.Fatal(diag)
	}
}

func TestBlueprintPublicationCLI(t *testing.T) {
	effective, blueprint, manifest, next := blueprintFixture(t)
	writeBlueprintSource(t, effective, blueprintEffectiveSource())
	published := filepath.Join(t.TempDir(), "live.yaml")
	projectionOutput(t, 0, "", "authentik-blueprint", "generate", "--effective", effective, "--blueprint", blueprint, "--public-host", "nas.example.test", "--manifest", manifest, "--next-manifest", next)
	projectionOutput(t, 0, "", "authentik-blueprint", "publish", "--source", blueprint, "--blueprint", published)
	staged, _ := readBlueprintFile(t, blueprint)
	if live, ok := readBlueprintFile(t, published); !ok || live != staged || !strings.Contains(live, "v2-demo-web") {
		t.Fatal(live)
	}
	if _, ok := readBlueprintFile(t, manifest); ok {
		t.Fatal("publish committed the manifest")
	}
	projectionOutput(t, 0, "", "authentik-blueprint", "commit", "--manifest", manifest, "--next-manifest", next)
	projectionOutput(t, 1, "", "authentik-blueprint", "commit", "--manifest", manifest, "--next-manifest", next)
	if body, ok := readBlueprintFile(t, manifest); !ok || strings.Contains(body, "recovery") || !strings.Contains(body, "v2-demo-web") {
		t.Fatal(body)
	}
}

func TestSessionProjectionCLI(t *testing.T) {
	input, err := json.Marshal(sessionProjectionFixture(t, "instance", "/srv/sessions", "instance"))
	if err != nil {
		t.Fatal(err)
	}
	raw := projectionOutput(t, 0, string(input), "session-project", "--systemctl", "/usr/bin/systemctl", "--podman", "/usr/bin/podman")
	var sessions []podman.ProjectedSession
	if err := json.Unmarshal([]byte(raw), &sessions); err != nil || len(sessions) != 1 || sessions[0].Target != sessionProjectionTarget || sessions[0].Descriptor == nil || sessions[0].Descriptor.Podman != "/usr/bin/podman" {
		t.Fatal(raw, err)
	}
}

func TestProjectionCommandsRejectTrailingDocuments(t *testing.T) {
	for _, args := range [][]string{
		{"activation-project"}, {"backup-project"},
		{"firewall-project"}, {"podman-networks"}, {"portal-project"}, {"quadlet-project", "--service", "demo"},
		{"session-project"}, {"source-watches"}, {"systemd-attachments"}, {"systemd-project", "--output-dir", t.TempDir()},
		{"systemd-validate"}, {"apply-budget", "--document-stdin"},
	} {
		t.Run(args[0], func(t *testing.T) {
			projectionOutput(t, 1, `{"services":{}} {}`, args...)
		})
	}
	projectionOutput(t, 2, `{"services":{}} {}`, "vm-project", "--service", "demo")
}

func writeProjectionTestTool(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}
