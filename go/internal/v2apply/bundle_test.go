package v2apply

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type checkpointFunc func(Phase, string) error

func (f checkpointFunc) Check(phase Phase, path string) error { return f(phase, path) }

func TestRollbackAndRetry(t *testing.T) {
	for _, phase := range []Phase{Staging, Apply, Verification, Commit} {
		t.Run(string(phase), func(t *testing.T) {
			root := t.TempDir()
			old := filepath.Join(root, "old")
			stale := filepath.Join(root, "stale")
			fresh := filepath.Join(root, "fresh")
			for _, path := range []string{old, stale} {
				if err := os.WriteFile(path, []byte("prior"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			req := Request{
				Files:   []File{{old, []byte("new"), 0640}, {fresh, []byte("fresh"), 0644}},
				Remove:  []string{stale},
				Changed: []string{fresh, old, stale},
			}
			injected := errors.New("injected failure")
			err := run(context.Background(), req, checkpointFunc(func(at Phase, path string) error {
				if at == phase && (at != Apply || path == stale) {
					return injected
				}
				return nil
			}))
			if !errors.Is(err, injected) || !strings.Contains(err.Error(), string(phase)) {
				t.Fatalf("unexpected error: %v", err)
			}
			for _, path := range []string{old, stale} {
				checkFile(t, path, "prior", 0600)
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 2 {
				t.Fatalf("rollback left unexpected files: %v, %v", entries, err)
			}
			if err := Run(context.Background(), req); err != nil {
				t.Fatal(err)
			}
			checkFile(t, old, "new", 0640)
			checkFile(t, fresh, "fresh", 0644)
			if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("stale projection remains: %v", err)
			}
			req.Changed = nil
			if err := Run(context.Background(), req); err != nil {
				t.Fatalf("identical replay: %v", err)
			}
		})
	}
}

func checkFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != content {
		t.Fatalf("%s: got %q, %v", path, data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != mode {
		t.Fatalf("%s: got %v, %v", path, info, err)
	}
}

func TestUnpublishedCandidateCanBeDiscardedAfterCollision(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	req := Request{
		Files:       []File{{first, []byte("new"), 0640}, {second, []byte("new"), 0644}},
		Changed:     []string{first, second},
		Unpublished: true,
	}
	err := run(context.Background(), req, checkpointFunc(func(phase Phase, path string) error {
		if phase == Apply && path == second {
			return os.WriteFile(path, []byte("collision"), 0600)
		}
		return nil
	}))
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected collision: %v", err)
	}
	checkFile(t, first, "new", 0640)
	checkFile(t, second, "collision", 0600)
	if err := Run(context.Background(), req); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected occupied candidate rejection: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("candidate has staged files: %v, %v", entries, err)
	}
}

func TestRollbackFailureRetainsCopyAndRestoresOtherFiles(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("prior"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	req := Request{
		Files:   []File{{first, []byte("new"), 0640}, {second, []byte("new"), 0644}},
		Changed: []string{first, second},
	}
	injected := errors.New("injected restore failure")
	err := run(context.Background(), req, checkpointFunc(func(phase Phase, path string) error {
		if phase == Verification && path == second {
			return os.WriteFile(path, []byte("corrupt"), 0644)
		}
		if phase == Rollback && path == second {
			return injected
		}
		return nil
	}))
	if !errors.Is(err, injected) || !strings.Contains(err.Error(), "read-back differs") {
		t.Fatalf("expected verification and rollback errors: %v", err)
	}
	checkFile(t, first, "prior", 0600)
	backups, err := filepath.Glob(filepath.Join(root, ".second.*"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("expected one recovery copy: %v, %v", backups, err)
	}
	checkFile(t, backups[0], "prior", 0600)
}

func TestPrepareStorageDir(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "service", "containers")
	if err := prepareStorageDir(path, -1); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0750 {
		t.Fatalf("unexpected storage permissions: %v, %v", info, err)
	}
	if err := prepareStorageDir(filepath.Join(path, "missing"), -1); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareStorageDir(filepath.Join(path, "file", "invalid"), -1); err == nil {
		t.Fatal("storage preparation accepted a non-directory ancestor")
	}
}
