package nascommon

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestReadFileLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if _, err := ReadFileLimit(path, 4); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	for content, ok := range map[string]bool{"": true, "1234": true, "12345": false} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if raw, err := ReadFileLimit(path, 4); (err == nil) != ok || ok && string(raw) != content {
			t.Errorf("%q: %q, %v", content, raw, err)
		}
	}
}
