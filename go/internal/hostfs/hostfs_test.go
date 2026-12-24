package hostfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func TestMoveRefusesExistingDestination(t *testing.T) {
	dir := t.TempDir()
	src := syspath.MustAbs(filepath.Join(dir, "src"))
	dst := syspath.MustAbs(filepath.Join(dir, "dst"))
	if err := os.WriteFile(src.String(), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", dst.String()); err != nil {
		t.Fatal(err)
	}
	if err := MoveNoReplace(src, dst); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("destination collision: %v", err)
	}
	if err := Unlink(dst); err != nil {
		t.Fatal(err)
	}
	if err := MoveNoReplace(src, dst); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst.String())
	if err != nil || string(got) != "original" {
		t.Fatalf("moved file: %q, %v", got, err)
	}
	if _, err := Lstat(src); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("source still exists: %v", err)
	}
}

func TestPublishDatabaseKeepsTheFormerOne(t *testing.T) {
	dir := syspath.MustAbs(t.TempDir())
	next, live, aside := dir.Join(syspath.MustName("next")), dir.Join(syspath.MustName("live")), dir.Join(syspath.MustName("aside"))
	write := func(p syspath.Abs, content string) {
		if err := os.WriteFile(p.String(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want map[syspath.Abs]string) {
		t.Helper()
		for p, content := range want {
			if got, _ := os.ReadFile(p.String()); string(got) != content {
				t.Fatalf("%s = %q, want %q", p, got, content)
			}
		}
	}
	write(next, "first")
	if err := PublishDatabase(next, live, syspath.Abs{}); err != nil {
		t.Fatal(err)
	}
	check(map[syspath.Abs]string{next: "", live: "first"})
	write(next, "second")
	if err := PublishDatabase(next, live, syspath.Abs{}); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("replaced a database without keeping it: %v", err)
	}
	if err := PublishDatabase(next, live, aside); err != nil {
		t.Fatal(err)
	}
	check(map[syspath.Abs]string{next: "", live: "second", aside: "first"})
	write(next, "third")
	if err := PublishDatabase(next, live, aside); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("replaced a kept database: %v", err)
	}
	check(map[syspath.Abs]string{next: "third", live: "second", aside: "first"})
}

func TestMoveDoesNotTraverseSymlinkedParent(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	src := syspath.MustAbs(filepath.Join(dir, "src"))
	dst := syspath.MustAbs(filepath.Join(dir, "link", "dst"))
	if err := os.Mkdir(src.String(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MoveNoReplace(src, dst); err == nil {
		t.Fatal("moved through a symlink")
	}
	if err := RemoveAll(dst); err == nil {
		t.Fatal("removed through a symlink")
	}
	if err := RemoveAll(dst.Dir()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("unlink followed the symlink:", err)
	}
	if err := MoveNoReplace(src, syspath.MustAbs(filepath.Join(dir, "next"))); err != nil {
		t.Fatal(err)
	}
}

func TestRootFileOperationsUseTheNamedEntry(t *testing.T) {
	dir := syspath.MustAbs(t.TempDir()).Join(syspath.MustName("new"))
	if err := Mkdir(dir, os.Getuid(), os.Getgid(), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(dir); err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.WriteFile("file", []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	file := dir.Join(syspath.MustName("file"))
	if err := RestoreFileMetadata(file, os.Getuid(), os.Getgid(), 0o400); err != nil {
		t.Fatal(err)
	}
	link := dir.Join(syspath.MustName("link"))
	if err := ReplaceSymlink(file, link); err != nil {
		t.Fatal(err)
	}
	if err := RestoreFileMetadata(link, os.Getuid(), os.Getgid(), 0o600); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("metadata operation followed a symlink: %v", err)
	}
	st, err := Lstat(file)
	if err != nil || st.Mode&0o777 != 0o400 {
		t.Fatalf("file mode %o: %v", st.Mode, err)
	}
	if err := Unlink(link); err != nil {
		t.Fatal(err)
	}
	if err := RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
}

func TestMkdirExistingNeedsARealParentAndDirectory(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	make := func(parts ...string) error {
		path := syspath.MustAbs(filepath.Join(append([]string{dir}, parts...)...))
		return MkdirExisting(path, os.Getuid(), os.Getgid(), 0o2770)
	}
	if err := make("missing", "leaf"); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("missing parent: %v", err)
	}
	for range 2 {
		if err := make("leaf"); err != nil {
			t.Fatal(err)
		}
	}
	info, err := Lstat(syspath.MustAbs(filepath.Join(dir, "leaf")))
	if err != nil || info.Mode != unix.S_IFDIR|0o2770 {
		t.Fatalf("mode %o, %v", info.Mode, err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	for _, parts := range [][]string{{"link"}, {"link", "leaf"}, {"file"}} {
		if err := make(parts...); err == nil {
			t.Errorf("%v accepted", parts)
		}
	}
	after, err := os.Stat(outside)
	if entries, _ := os.ReadDir(outside); err != nil || len(entries) != 0 || after.Mode() != before.Mode() {
		t.Fatal("changed the target of a symlink")
	}
}

func TestFinalComponentOperationsRefuseRootAndZero(t *testing.T) {
	for _, p := range []syspath.Abs{{}, syspath.MustAbs("/")} {
		if err := RemoveAll(p); !errors.Is(err, unix.EINVAL) {
			t.Errorf("RemoveAll(%q) = %v, want EINVAL", p.String(), err)
		}
		if err := Unlink(p); !errors.Is(err, unix.EINVAL) {
			t.Errorf("Unlink(%q) = %v, want EINVAL", p.String(), err)
		}
	}
	if err := CheckDir(syspath.Abs{}); err == nil {
		t.Error("CheckDir accepted the zero path")
	}
}
