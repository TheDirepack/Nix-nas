package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

func TestBackupProjectionCLI(t *testing.T) {
	const input = `{"schemaVersion":3,"storageResources":{
 "db":{"path":"/data/db","stateClass":"authoritative","backup":{"enabled":true,"consistency":"native-dump"}},
 "dump":{"path":"/run/nas-control/backup-staging/db","stateClass":"derived"},
 "docs":{"path":"/data/docs","backup":{"enabled":true}},
 "media":{"path":"/data/media","dataset":"pool/media","backup":{"enabled":true,"consistency":"zfs-snapshot"}}},
 "services":{"export":{"managed":true,"enabled":true,"workload":{"kind":"job"},"storage":[{"resource":"db","access":"read"},{"resource":"dump","access":"write"}]}},
 "derived":{"backupResources":["db","docs","media"],"runtime":{"export":{"ownerUnit":"export.service"}}}}`
	raw := projectionOutput(t, 0, input, "backup-project")
	var projection backupProjection
	if err := json.Unmarshal([]byte(raw), &projection); err != nil || projection.Paths != "/data/docs\n" || len(projection.Inventory.Resources) != 3 {
		t.Fatal(raw, err)
	}
	dump := projection.Inventory.Resources[0].NativeDump
	if dump == nil || dump.PreparationUnit != "export.service" || dump.ArtifactResource != "dump" || projection.Inventory.Resources[2].ResticSource != nil {
		t.Fatal(raw)
	}
	var standalone nativeDump
	raw = projectionOutput(t, 0, input, "backup-project", "--native-dump", "db")
	if err := json.Unmarshal([]byte(raw), &standalone); err != nil || standalone != *dump {
		t.Fatal(raw, err)
	}
	for before, after := range map[string]string{"export.service": "-bad.service", "authoritative": "derived", "job": "daemon", "write": "read", "/data/docs": "/data/db", "pool/media": "", "/data/media": "/data/../etc", "/run/nas-control/backup-staging/db": "/data/docs", "zfs-snapshot": "invalid"} {
		t.Run(before, func(t *testing.T) { projectionOutput(t, 1, strings.Replace(input, before, after, 1), "backup-project") })
	}
}

func TestVaultwardenBackupArtifactProjection(t *testing.T) {
	const fixture = `{"schemaVersion":3,"storageResources":{
 "vaultwarden-data":{"path":"/tank/nas/bitwarden_rs","stateClass":"authoritative","backup":{"enabled":true,"consistency":"native-dump"}},
 "vaultwarden-dump":{"path":%q,"stateClass":"derived"}},
 "services":{"vaultwarden-dump":{"managed":true,"enabled":true,"workload":{"kind":"job"},"storage":[{"resource":"vaultwarden-data","access":"read"},{"resource":"vaultwarden-dump","access":"write"}]}},
 "derived":{"backupResources":["vaultwarden-data"],"runtime":{"vaultwarden-dump":{"ownerUnit":%q}}}}`
	const stagingRoot = "/var/lib/nas-backup/staging"
	const staged = stagingRoot + "/vaultwarden-data"
	const legacy = "/tank/nas/vaultwarden/backup"
	t.Setenv("NAS_V2_BACKUP_STAGING", stagingRoot)
	t.Setenv("NAS_V2_BACKUP_ARTIFACT_RELOCATIONS", `{"vaultwarden-data":{
 "preparationService":"vaultwarden-dump","preparationUnit":"backup-vaultwarden.service",
 "artifactResource":"vaultwarden-dump","artifactPath":"/tank/nas/vaultwarden/backup"}}`)
	for _, tc := range []struct{ path, unit, want string }{
		{staged, "backup-vaultwarden.service", staged},
		{legacy, "backup-vaultwarden.service", staged},
		{legacy, "custom-dump.service", legacy},
		{"/tank/custom/vaultwarden/backup", "backup-vaultwarden.service", "/tank/custom/vaultwarden/backup"},
	} {
		t.Run(tc.unit+tc.path, func(t *testing.T) {
			raw := projectionOutput(t, 0, fmt.Sprintf(fixture, tc.path, tc.unit), "backup-project")
			var projection backupProjection
			if err := json.Unmarshal([]byte(raw), &projection); err != nil {
				t.Fatal(raw, err)
			}
			if got := projection.Inventory.Resources[0].NativeDump.ArtifactPath; got != tc.want {
				t.Fatalf("artifact path = %q, want %q", got, tc.want)
			}
		})
	}
}

func writeProjectionFixture(t *testing.T, root, name, value string) string {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPlatformInventoryCLI(t *testing.T) {
	root := t.TempDir()
	base := writeProjectionFixture(t, root, "base.json", `{"schemaVersion":1,"capabilities":{"gpu-nvidia":true,"gpu-nvidia-cdi":true,"gpu-amd":true}}`)
	output := filepath.Join(root, "inventory.json")
	const uuid = "GPU-12345678-abcd-1234-abcd-123456789012"
	const metadata = "Device Minor: 3\nGPU UUID: " + uuid + "\n"
	writeProjectionFixture(t, root, "driver/pci0/information", metadata)
	writeProjectionFixture(t, root, "drm/renderD128/device/vendor", "0x1002\n")
	for _, name := range []string{"nvidia3", "nvidiactl", "dri/renderD128"} {
		writeProjectionFixture(t, root, "dev/"+name, "")
	}
	args := []string{"platform-probe", "--base", base, "--output", output, "--sys-class-drm", filepath.Join(root, "drm"), "--dev-root", filepath.Join(root, "dev"), "--proc-nvidia-gpus", filepath.Join(root, "driver"), "--nvidia-ctk-bin", filepath.Join(root, "missing")}
	projectionOutput(t, 0, "", args...)
	var inventory platformInventory
	if err := readDescriptor(output, &inventory); err != nil {
		t.Fatal(err)
	}
	gpu := inventory.Accelerators["NVIDIA"]
	if gpu == nil || len(gpu.Selectors) != 2 || gpu.Selectors[1].Value != v2spec.NVIDIASelectorPrefix+uuid || len(gpu.Selectors[0].Values) != 2 || len(inventory.Accelerators["AMD"].Selectors) != 1 {
		t.Fatalf("%+v", inventory)
	}
	writeProjectionFixture(t, root, "driver/pci1/information", metadata)
	if diag := projectionOutput(t, 2, "", args...); !strings.Contains(diag, "duplicate NVIDIA GPU minor") {
		t.Fatal(diag)
	}
}

func TestSourceWatchesCLI(t *testing.T) {
	root := t.TempDir()
	source := writeProjectionFixture(t, root, "demo/compose.yaml", "services: {}")
	input := fmt.Sprintf(`{"services":{"demo":{"managed":true,"runtime":{"type":"compose","source":%q}},"off":{"enabled":false,"managed":true,"runtime":{"type":"vm"}}}}`, source)
	args := []string{"source-watches", "--app-root", root}
	raw := projectionOutput(t, 0, input, args...)
	var units map[string]string
	if err := json.Unmarshal([]byte(raw), &units); err != nil || len(units) != 1 || !strings.Contains(units["nas-v2-source-demo.path"], "PathChanged="+source+"\n") {
		t.Fatal(raw, err)
	}
	outside := writeProjectionFixture(t, root, "other/compose.yaml", "services: {}")
	projectionOutput(t, 1, strings.Replace(input, source, outside, 1), args...)
	projectionOutput(t, 1, input, "source-watches", "--app-root", root, "--systemd-analyze", filepath.Join(root, "missing"))
}
