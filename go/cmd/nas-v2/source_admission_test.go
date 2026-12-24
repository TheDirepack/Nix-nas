package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/projection"
)

func TestCheckSourcesReportsEveryRefusedService(t *testing.T) {
	options, effective := referenceAppliance(t)
	root := options.systemd.AppRoot
	if err := projection.CheckSources(effective, root); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"database/database.container": "[Container]\nImage=app:1\nPodmanArgs=--privileged\n",
		"media/compose.yaml":          "services: {server: {image: app, privileged: true}}\n",
		"sensor/domain.xml":           `<domain type="kvm"><name>other</name></domain>`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	err := projection.CheckSources(effective, root)
	for _, want := range []string{`"database"`, "PodmanArgs", `"media"`, `sets "privileged"`, `"sensor"`, "another owner"} {
		requireRefusal(t, err, want)
	}
}

func requireRefusal(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Fatalf("got %v, want %q", err, want)
	}
}
