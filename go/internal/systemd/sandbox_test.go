package systemd

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
)

func TestSandboxDirectives(t *testing.T) {
	for _, path := range []string{"/srv/../etc", "/var/lib/nas-control/apps", "/var/lib", "/run", "/nix"} {
		if _, err := SandboxLines(appmodel.Sandbox{WritablePaths: []string{path}}); err == nil {
			t.Errorf("systemd sandbox made %s writable", path)
		}
	}
	sandbox := decoded[appmodel.Sandbox](t, `{"tmpfs":[{"path":"/var/tmp","sizeBytes":67108864}]}`)
	sandbox.WritablePaths = []string{"/srv/app/data"}
	lines, err := SandboxLines(sandbox)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`TemporaryFileSystem="/var/tmp:size=67108864"`, `ReadWritePaths="/srv/app/data"`} {
		if !slices.Contains(lines, expected) {
			t.Errorf("missing %q in %v", expected, lines)
		}
	}
}

func decoded[T any](t *testing.T, raw string) (value T) {
	t.Helper()
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatal(raw, err)
	}
	return value
}
