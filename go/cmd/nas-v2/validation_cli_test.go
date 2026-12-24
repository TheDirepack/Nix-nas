package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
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

func sessionProjectionFixture(t *testing.T, scope, root, variable string) map[string]any {
	t.Helper()
	schema, err := compiler.LoadSchema(v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := appspec.Parse(fmt.Appendf(nil, `
schemaVersion: 3
storageResources:
  workspace:
    path: %[1]s
    pathTemplate: %[1]s/{%[2]s}
    scope: %[3]s
    stateClass: authoritative
services:
  agent:
    name: Coding session
    workload: {kind: session}
    runtime: {type: oci, image: example.invalid/agent:1, command: [agent]}
    storage:
      - {resource: workspace, mountPath: /workspace, access: write}
    network:
      mode: isolated
      outboundDefault: deny
      lanAccess: false
`, root, variable, scope))
	if err != nil {
		t.Fatal(err)
	}
	effective, err := schema.Compile(document, nil)
	if err != nil {
		t.Fatal(err)
	}
	return effective
}

const sessionProjectionTarget = "nas-v2-session-agent.target"

func TestAttachmentDescriptorLimit(t *testing.T) {
	const limit = 16 << 20
	packet := "{}" + strings.Repeat(" ", limit-2)
	projectionOutput(t, 0, packet, "systemd-attachments")
	for _, suffix := range []string{" ", "{}"} {
		if diag := projectionOutput(t, 1, packet+suffix, "systemd-attachments"); !strings.Contains(diag, "exceeds 16 MiB") {
			t.Fatal(diag)
		}
	}
}
