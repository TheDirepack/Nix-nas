package privfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenAcceptsOnlyPrivateRegularFilesOfTheOwner(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("value"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	owner := os.Geteuid()
	file, err := Open(write("ok", 0o400), owner)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(file); string(got) != "value" {
		t.Fatalf("%q", got)
	}
	_ = file.Close()

	link := filepath.Join(dir, "link")
	if err := os.Symlink(write("target", 0o600), link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "dir")
	if err := os.Mkdir(fifo, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		path    string
		owner   int
		problem Problem
		text    string
	}{
		"missing":     {filepath.Join(dir, "missing"), owner, CannotOpen, "unable to open"},
		"symlink":     {link, owner, CannotOpen, "without following symlinks"},
		"directory":   {fifo, owner, NotRegular, "not a regular file"},
		"group":       {write("g", 0o640), owner, GroupOrOther, "group or other"},
		"other":       {write("o", 0o604), owner, GroupOrOther, "group or other"},
		"other owner": {write("w", 0o600), owner + 1, UntrustedParent, "directory of"},
		"root only":   {write("r", 0o600), 0, UntrustedParent, "directory of"},
	} {
		if owner == 0 && name == "root only" {
			continue
		}
		_, err := Open(tc.path, tc.owner)
		problem, ok := ProblemOf(err)
		if err == nil || !ok || problem != tc.problem || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: %v", name, err)
		}
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(open, 0o777)
	if err := os.WriteFile(filepath.Join(open, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(open, "f"), owner); err == nil || !strings.Contains(err.Error(), "directory of") {
		t.Errorf("a group- or other-writable parent was accepted: %v", err)
	}
	if owner != 0 {
		if _, err := Open(filepath.Join(dir, "ok"), owner+1); err == nil {
			t.Errorf("a parent owned by another user was accepted")
		}
	}
	// A symlinked parent component is allowed: the activated secret tree is reached through one.
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	if file, err := Open(filepath.Join(alias, "ok"), owner); err != nil {
		t.Errorf("symlinked parent refused: %v", err)
	} else {
		_ = file.Close()
	}
	if file, err := Open("relative-missing", owner); err == nil {
		_ = file.Close()
		t.Error("missing relative file")
	}
	if _, ok := ProblemOf(errors.New("other")); ok {
		t.Fatal("foreign error")
	}
	if (&Error{CannotStat, "p", errors.New("x")}).Error() == "" || errors.Unwrap(&Error{CannotStat, "p", io.EOF}) != io.EOF {
		t.Fatal("stat error")
	}
}
