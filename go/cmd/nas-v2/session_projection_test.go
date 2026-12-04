package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

func sessionProjectionFixture(t *testing.T, scope, root, variable string) map[string]any {
	t.Helper()
	schema, err := loadOfflineSchema(v2TestFixturePath(t, "NAS_V2_TEST_SCHEMA", "schemas/managed-services-v3.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := v2spec.Parse(fmt.Appendf(nil, `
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

func runSessionSystemdProjection(t *testing.T, effective map[string]any, output string) (systemdProjection, error) {
	t.Helper()
	raw, err := json.Marshal(effective)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := projectSystemd(t.Context(), raw, systemdProjectionOptions{
		output: output, systemctl: "/usr/bin/systemctl", compose: composeNativeTools{podman: "/usr/bin/podman"},
	})
	if err != nil {
		return projection, err
	}
	var network networkEffective
	if err := json.Unmarshal(raw, &network); err != nil {
		t.Fatal(err)
	}
	err = augmentV2Networks(&projection, network, output, true)
	return projection, err
}

func readSessionProjection(t *testing.T, effective map[string]any, output string) (systemdProjection, sessionDescriptor) {
	t.Helper()
	projection, err := runSessionSystemdProjection(t, effective, output)
	if err != nil {
		t.Fatal(err)
	}
	data := projection.Files[filepath.Join(output, "descriptors/agent.session.json")]
	var descriptor sessionDescriptor
	if err := json.Unmarshal(data, &descriptor); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"python"`, `"runner"`} {
		if strings.Contains(string(data), field) {
			t.Errorf("unexpected field %s in descriptor: %s", field, data)
		}
	}
	return projection, descriptor
}

func TestSessionSystemdProjection(t *testing.T) {
	output := t.TempDir()
	effective := sessionProjectionFixture(t, "instance", "/srv/sessions", "instance")
	projection, descriptor := readSessionProjection(t, effective, output)
	if len(projection.Files[filepath.Join(output, "units", sessionProjectionTarget)]) == 0 ||
		!slices.Contains(projection.Manifest.OwnedUnits, sessionProjectionTarget) ||
		slices.Contains(projection.Manifest.StartUnits, sessionProjectionTarget) {
		t.Fatalf("unexpected session target manifest: %+v", projection.Manifest)
	}
	for path := range projection.Files {
		if filepath.Base(path) == "nas-v2-session-agent@.service" {
			t.Errorf("session generated persistent template %s", path)
		}
	}
	for _, unit := range projection.Manifest.OwnedUnits {
		if strings.HasSuffix(unit, "@.service") {
			t.Errorf("session owns a persistent template %s", unit)
		}
	}
	if descriptor.SchemaVersion != 3 || descriptor.SystemdRun != "/usr/bin/systemd-run" ||
		descriptor.RequiresUser == nil || *descriptor.RequiresUser || len(descriptor.VolumeTemplates) != 1 ||
		descriptor.VolumeTemplates[0].SourceTemplate != "/srv/sessions/{instance}" ||
		strings.Contains(strings.Join(descriptor.RunArgs, " "), "/srv/sessions:/workspace") {
		t.Fatalf("unexpected session descriptor: %+v", descriptor)
	}
	network := string(projection.Files[filepath.Join(output, "quadlet/nas-v2-snet-agent.network")])
	for _, line := range []string{"PartOf=" + sessionProjectionTarget, "NetworkName=nas-v2-session-agent", "NetworkDeleteOnStop=true"} {
		if !strings.Contains(network, line+"\n") {
			t.Errorf("network missing %q: %s", line, network)
		}
	}
	for _, unit := range []string{sessionProjectionTarget, "nas-v2-snet-agent-network.service"} {
		if !slices.Contains(descriptor.Requires, unit) {
			t.Errorf("session missing required unit %s", unit)
		}
	}

	effective["services"].(map[string]any)["agent"].(map[string]any)["enabled"] = false
	disabled, err := runSessionSystemdProjection(t, effective, output)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(disabled.Manifest.StopUnits, sessionProjectionTarget) ||
		!slices.Contains(disabled.Manifest.OwnedUnits, sessionProjectionTarget) ||
		disabled.Files[filepath.Join(output, "units", sessionProjectionTarget)] != nil {
		t.Fatalf("unexpected disabled session projection: %+v", disabled.Manifest)
	}
}

func TestSessionSystemdProjectionUserAndAccelerator(t *testing.T) {
	effective := sessionProjectionFixture(t, "user", "/srv/users", "user")
	service := effective["services"].(map[string]any)["agent"].(map[string]any)
	accelerator := map[string]any{"type": "gpu", "mode": "shared", "quantity": 1, "device": "nvidia.com/gpu=all"}
	service["resources"].(map[string]any)["accelerators"] = []any{accelerator}
	output := t.TempDir()
	_, descriptor := readSessionProjection(t, effective, output)
	if descriptor.RequiresUser == nil || !*descriptor.RequiresUser || len(descriptor.VolumeTemplates) != 1 ||
		descriptor.VolumeTemplates[0].Scope != "user" || descriptor.VolumeTemplates[0].SourceTemplate != "/srv/users/{user}" {
		t.Fatalf("unexpected user-scoped session: %+v", descriptor)
	}
	device := slices.Index(descriptor.RunArgs, "--device")
	if device < 0 || device+1 == len(descriptor.RunArgs) || descriptor.RunArgs[device+1] != "nvidia.com/gpu=all" {
		t.Fatalf("CDI selector missing from argv: %v", descriptor.RunArgs)
	}
	accelerator["target"] = "/dev/dri/renderD128"
	if _, err := runSessionSystemdProjection(t, effective, output); err == nil ||
		!strings.Contains(err.Error(), "CDI accelerator selectors may not declare a device-path target") {
		t.Fatalf("CDI device-path target error = %v", err)
	}
}

func TestSessionSystemdProjectionFingerprintBindsResources(t *testing.T) {
	for _, field := range []string{"storage path", "path template", "resource name", "credential path"} {
		t.Run(field, func(t *testing.T) {
			effective := sessionProjectionFixture(t, "instance", "/srv/sessions", "instance")
			agent := effective["services"].(map[string]any)["agent"].(map[string]any)
			credential := map[string]any{"path": "/run/credentials/old", "required": true}
			effective["credentials"] = map[string]any{"token": credential}
			agent["credentials"] = []any{map[string]any{"credential": "token", "use": "file", "mountPath": "/run/token"}}
			output := t.TempDir()
			before, _ := readSessionProjection(t, effective, output)
			resources := effective["storageResources"].(map[string]any)
			workspace := resources["workspace"].(map[string]any)
			switch field {
			case "storage path":
				workspace["path"] = "/srv/new-sessions"
				workspace["pathTemplate"] = "/srv/new-sessions/{instance}"
			case "path template":
				workspace["pathTemplate"] = "/srv/sessions/{instance}/data"
			case "resource name":
				resources["workspace-copy"] = workspace
				agent["storage"].([]any)[0].(map[string]any)["resource"] = "workspace-copy"
			case "credential path":
				credential["path"] = "/run/credentials/new"
			}
			after, _ := readSessionProjection(t, effective, output)
			old := before.Manifest.Fingerprints[sessionProjectionTarget]
			current := after.Manifest.Fingerprints[sessionProjectionTarget]
			if old == "" || current == "" || old == current {
				t.Fatalf("session fingerprint did not track %s: %q -> %q", field, old, current)
			}
			if field != "resource name" {
				path := filepath.Join(output, "descriptors/agent.session.json")
				if slices.Equal(before.Files[path], after.Files[path]) {
					t.Errorf("session descriptor did not track %s", field)
				}
			}
		})
	}
}

func TestSystemdProjectionRejectsDaemonDependencyOnSession(t *testing.T) {
	effective := sessionProjectionFixture(t, "instance", "/srv/sessions", "instance")
	effective["services"].(map[string]any)["consumer"] = map[string]any{
		"workload":     map[string]any{"kind": "daemon"},
		"dependencies": []any{map[string]any{"service": "agent", "condition": "started"}},
	}
	if _, err := runSessionSystemdProjection(t, effective, t.TempDir()); err == nil ||
		!strings.Contains(err.Error(), "may not depend on session template") {
		t.Fatalf("daemon dependency on session error = %v", err)
	}
}
