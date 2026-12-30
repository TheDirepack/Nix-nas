package statefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
)

func TestAFailureAfterTheChangeIsCommitted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	fault := errors.New("input/output error")
	previous := syncDirectory
	t.Cleanup(func() { syncDirectory = previous })
	syncDirectory = func(string) error { return fault }
	if err := WritePrivate(path, []byte("new")); !outcome.IsCommitted(err) || !errors.Is(err, fault) {
		t.Errorf("write: %v", err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "new" {
		t.Errorf("content %q", raw)
	}
	if err := WritePrivate(filepath.Join(path, "below"), nil); err == nil || outcome.IsCommitted(err) {
		t.Errorf("a write that changed nothing: %v", err)
	}
	if err := Remove(path); !outcome.IsCommitted(err) {
		t.Errorf("removal: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file is still there: %v", err)
	}
}
