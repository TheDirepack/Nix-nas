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
		"other owner": {write("w", 0o600), owner + 1, WrongOwner, "not owned"},
		"root only":   {write("r", 0o600), 0, WrongOwner, "not owned"},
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
	if _, ok := ProblemOf(errors.New("other")); ok {
		t.Fatal("foreign error")
	}
	if (&Error{CannotStat, "p", errors.New("x")}).Error() == "" || errors.Unwrap(&Error{CannotStat, "p", io.EOF}) != io.EOF {
		t.Fatal("stat error")
	}
}
