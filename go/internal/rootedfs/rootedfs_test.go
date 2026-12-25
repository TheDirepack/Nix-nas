package rootedfs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteCreatesFilesAndNeverReplacesOne(t *testing.T) {
	root := t.TempDir()
	first, second := filepath.Join(root, "effective.json"), filepath.Join(root, "systemd", "units", "demo.service")
	files := []File{{first, []byte("{}"), 0o640}, {second, []byte("[Unit]"), 0o644}}
	if err := Write(t.Context(), root, files); err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file.Path)
		info, statErr := os.Stat(file.Path)
		if err != nil || statErr != nil || string(data) != string(file.Data) || info.Mode().Perm() != file.Mode {
			t.Fatalf("%s: %q %v %v %v", file.Path, data, info, err, statErr)
		}
	}
	if err := Write(t.Context(), root, []File{{first, []byte("changed"), 0o640}}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("an existing file was accepted: %v", err)
	}
	if data, _ := os.ReadFile(first); string(data) != "{}" {
		t.Fatalf("the file was replaced: %q", data)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Write(canceled, root, files); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestNothingIsWrittenOutsideTheRoot(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(outside, "file"), filepath.Join(root, "..", "file"), filepath.Join(root, "link", "file"), "file"} {
		if err := Write(t.Context(), root, []File{{path, nil, 0o600}}); err == nil {
			t.Errorf("Write accepted %s", path)
		}
		if err := PrepareStorage(t.Context(), root, []string{path}); err == nil && filepath.Dir(path) != filepath.Join(root, "link") {
			t.Errorf("PrepareStorage accepted %s", path)
		}
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatalf("something was written outside the root: %v %v", entries, err)
	}
}

func TestPrepareStorageDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service", "containers")
	if err := PrepareStorage(t.Context(), dir, []string{path}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o750 {
		t.Fatalf("unexpected storage permissions: %v, %v", info, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.WriteFile(filepath.Join(path, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareStorageDir(root, filepath.Join("service", "containers", "file", "invalid"), -1); err == nil {
		t.Fatal("storage preparation accepted a non-directory ancestor")
	}
}

func TestBeneathNeedsAnAbsoluteRoot(t *testing.T) {
	if !Beneath("/srv/app/", "/srv/app/x/../data") || Beneath("/srv/app", "/srv/app/../other") {
		t.Fatal("paths are not cleaned before the comparison")
	}
	for _, root := range []string{"", ".", "srv/app"} {
		if Beneath(root, "srv/app/data") || Beneath(root, root) {
			t.Fatalf("relative root %q holds a path", root)
		}
	}
}
