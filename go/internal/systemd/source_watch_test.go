package systemd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
)

func TestSourceWatchPathValue(t *testing.T) {
	input := `/managed/source with spaces %n "quoted" \literal.yaml`
	value, err := sourceWatchPathValue(input)
	if err != nil || value != strings.ReplaceAll(input, "%", "%%") {
		t.Fatalf("source path = %q, %v", value, err)
	}
	for _, suffix := range []string{"\x00Unit=other.service", "\rUnit=other.service", "\nUnit=other.service", " ", "\t", "\v", "\f", "\\"} {
		if _, err := sourceWatchPathValue("/managed/source" + suffix); err == nil {
			t.Errorf("accepted unsafe path ending %q", suffix)
		}
	}
}

func TestSourceSymlinkLoopsAndMultipleParents(t *testing.T) {
	root := t.TempDir()
	selectors := filepath.Join(root, "selectors")
	if err := os.Mkdir(selectors, 0o700); err != nil {
		t.Fatal(err)
	}
	configured := filepath.Join(root, "compose.yaml")
	if err := os.Symlink("selectors/current.yaml", configured); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../compose.yaml", filepath.Join(selectors, "current.yaml")); err != nil {
		t.Fatal(err)
	}
	parents, err := sourceLinkParents(root, configured)
	slices.Sort(parents)
	if err != nil || !slices.Equal(parents, []string{root, selectors}) {
		t.Fatalf("symlink parents = %v, %v", parents, err)
	}
	if _, err := appsource.ManagedPath(root, "demo", configured, 0); err == nil {
		t.Fatal("cyclic managed source was accepted")
	}
}
