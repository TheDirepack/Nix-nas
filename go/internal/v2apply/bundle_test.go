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
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := prepareStorageDir(root, filepath.Join("service", "containers"), -1); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "service", "containers")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0750 {
		t.Fatalf("unexpected storage permissions: %v, %v", info, err)
	}
	if err := prepareStorageDir(root, filepath.Join("service", "containers", "missing"), -1); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareStorageDir(root, filepath.Join("service", "containers", "file", "invalid"), -1); err == nil {
		t.Fatal("storage preparation accepted a non-directory ancestor")
	}
}

func TestStoragePreparationStaysBeneathItsRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	inside := filepath.Join(root, "service", "data")
	if err := PrepareStorageIn(context.Background(), root, []string{inside}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(inside); err != nil {
		t.Fatalf("storage directory was not created: %v", err)
	}
	err := PrepareStorageIn(context.Background(), root, []string{filepath.Join(outside, "escape")})
	if err == nil || !strings.Contains(err.Error(), "outside the permitted output roots") {
		t.Fatalf("storage preparation accepted a path outside its root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "escape")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("storage preparation touched a path outside its root: %v", err)
	}
}

func TestBundleRejectsSymlinkedParentOutsideItsRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(root, "linked")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(link, "projection.conf")
	req := Request{
		Files:   []File{{destination, []byte("new"), 0644}},
		Changed: []string{destination},
		Roots:   []string{root},
	}
	err := Run(context.Background(), req)
	if err == nil {
		t.Fatal("the worker wrote through a symlinked parent")
	}
	if _, statErr := os.Lstat(filepath.Join(outside, "projection.conf")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the worker escaped its output root: %v", statErr)
	}
}

func TestBundleRejectsDestinationOutsideExplicitRoots(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "projection.conf")
	req := Request{
		Files:   []File{{outside, []byte("new"), 0644}},
		Changed: []string{outside},
		Roots:   []string{root},
	}
	err := Run(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "outside the permitted output roots") {
		t.Fatalf("the worker accepted a destination outside its roots: %v", err)
	}
	if _, statErr := os.Lstat(outside); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the worker created a destination outside its roots: %v", statErr)
	}
}

func TestBundleWithoutRootsFallsBackToTheCommonAncestor(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "projection.conf")
	if err := Run(context.Background(), Request{
		Files:   []File{{inside, []byte("new"), 0644}},
		Changed: []string{inside},
	}); err != nil {
		t.Fatal(err)
	}
	checkFile(t, inside, "new", 0644)
	if _, err := openRoots([]string{string(filepath.Separator)}); err == nil {
		t.Fatal("the filesystem root was accepted as an output root")
	}
}

func TestPrepareStorageEmptyIsNoop(t *testing.T) {
	if err := PrepareStorage(context.Background(), nil); err != nil {
		t.Fatalf("empty storage request: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := PrepareStorage(ctx, nil); err != context.Canceled {
		t.Fatalf("canceled empty storage request: %v", err)
	}
}

func TestMissingProjectionRootIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "apps")
	set, err := openRoots([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	defer set.Close()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0o027 != 0 {
		t.Fatalf("unexpected projection root permissions: %v, %v", info, err)
	}
}

func TestOpenRootsKeepsParentAndDistinctSibling(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "app")
	child := filepath.Join(parent, "nested")
	sibling := filepath.Join(base, "app-other")
	opened, err := openRoots([]string{child, sibling, parent, parent})
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if len(opened.entries) != 2 {
		t.Fatalf("got %d roots, want two disjoint roots", len(opened.entries))
	}
	for path, want := range map[string]string{child: parent, sibling: sibling} {
		root, _, err := opened.locate(filepath.Join(path, "unit"))
		if err != nil || root.Name() != want {
			t.Fatalf("locate under %q returned %v, %v, want %q", path, root, err, want)
		}
	}
	if _, err := os.Stat(child); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("opening roots should leave nested directory absent, got %v", err)
	}
}

func TestBundleSharesDataAcrossDestinationsWithStaleRemoval(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	stale := filepath.Join(root, "stale")
	if err := os.WriteFile(stale, []byte("obsolete"), 0600); err != nil {
		t.Fatal(err)
	}
	data := []byte("shared")
	req := Request{
		Files:   []File{{first, data, 0600}, {second, data, 0640}},
		Remove:  []string{stale},
		Changed: []string{first, second, stale},
	}
	if err := Run(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	checkFile(t, first, "shared", 0600)
	checkFile(t, second, "shared", 0640)
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale destination still present or inaccessible: %v", err)
	}
}
