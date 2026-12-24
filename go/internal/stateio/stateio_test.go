package stateio

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
)

func TestExtractionAbortRemovesEverythingItCreated(t *testing.T) {
	root := t.TempDir()
	extraction, err := BeginExtraction(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := extraction.Member("payload/saved", false, 0o640, 3, strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	if err := extraction.Member("payload/truncated", false, 0o640, 5, strings.NewReader("xyz")); err == nil {
		t.Fatal("accepted a truncated member")
	}
	if err := extraction.Abort(); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("partial output left behind: %v (%v)", entries, err)
	}
}

func TestExtractionRefusesExistingSymlinkAncestor(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "payload")); err != nil {
		t.Fatal(err)
	}
	extraction, err := BeginExtraction(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = extraction.Abort() }()
	if err := extraction.Member("payload/new", false, 0o640, 3, strings.NewReader("abc")); err == nil {
		t.Fatal("extracted through a symlink")
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatalf("external directory changed: %v (%v)", entries, err)
	}
}

func TestReplaceAuthorityPreservesLocalPolicy(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to exercise chown")
	}
	const rootUID, rootGID = 1234, 2345
	const fileUID, fileGID = 5432, 3456
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "destination")
	for _, dir := range []string{source, destination} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(destination, rootUID, rootGID); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(destination, "local")
	if err := os.WriteFile(local, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(local, fileUID, fileGID); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"local", "new"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte("restored"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := replaceAuthority(source, destination, pathPolicy{Sensitive: true, Mode: 0o700}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		name     string
		uid, gid uint32
		mode     fs.FileMode
	}{
		{".", rootUID, rootGID, 0o750},
		{"local", fileUID, fileGID, 0o600},
		{"new", rootUID, rootGID, 0o640},
	} {
		info, err := os.Stat(filepath.Join(destination, want.name))
		if err != nil {
			t.Fatal(err)
		}
		metadata := info.Sys().(*syscall.Stat_t)
		if got := info.Mode().Perm(); got != want.mode || metadata.Uid != want.uid || metadata.Gid != want.gid {
			t.Errorf("%s has mode %o and ownership %d:%d", want.name, got, metadata.Uid, metadata.Gid)
		}
	}
}

func TestReplaceAndRemoveRefuseSymlinkAuthority(t *testing.T) {
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "destination")
	original := []byte("keep")
	if err := os.WriteFile(source, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, destination); err != nil {
		t.Fatal(err)
	}
	if err := replaceAuthority(source, destination, pathPolicy{Mode: 0o600}); err == nil {
		t.Fatal("replaced a symlink authority")
	}
	if err := removeAuthority(destination); err == nil {
		t.Fatal("removed a symlink authority")
	}
	got, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("symlink referent changed: %q (%v)", got, err)
	}
	if _, err := os.Lstat(destination); errors.Is(err, fs.ErrNotExist) {
		t.Fatal("symlink was removed")
	}
}

func TestExtractionAbortReportsWhatRemains(t *testing.T) {
	root := t.TempDir()
	extraction, err := BeginExtraction(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := extraction.Member("payload", true, 0o750, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "payload", "foreign"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := extraction.Abort(); err == nil || !strings.Contains(err.Error(), "payload") {
		t.Fatalf("residue was not reported: %v", err)
	}
}

func TestReplaceAuthoritySeparatesCommitFromCleanup(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes a read-only directory")
	}
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "destination")
	locked := filepath.Join(destination, "locked")
	for _, dir := range []string{source, locked} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for path, content := range map[string]string{filepath.Join(source, "data"): "new", filepath.Join(locked, "data"): "old"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(locked, 0o500); err != nil { // #nosec G302 -- the fixture stops the removal of the old content
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(root, ".destination.nas-state-work", "replacement", "locked"), 0o700) // #nosec G302 -- lets TempDir clean up
	})
	err := replaceAuthority(source, destination, pathPolicy{Mode: 0o700})
	if !outcome.IsCommitted(err) || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("error after the exchange = %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(destination, "data")); err != nil || string(raw) != "new" {
		t.Fatalf("new content is not live: %q, %v", raw, err)
	}
	if err := replaceAuthority(filepath.Join(root, "missing"), destination, pathPolicy{Mode: 0o700}); err == nil || outcome.IsCommitted(err) {
		t.Fatalf("a refused replacement claims a commit: %v", err)
	}
}
