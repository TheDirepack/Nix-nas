package nassetup

import (
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// currentAccount is the test user and its primary group: the only owner an
// unprivileged test may chown to.
func currentAccount(t *testing.T) (owner, group string) {
	t.Helper()
	u, err := user.Current()
	mustOK(t, err)
	g, err := user.LookupGroupId(u.Gid)
	mustOK(t, err)
	return u.Username, g.Name
}

func realTemp(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	mustOK(t, err)
	return dir
}

func TestMkdirOwnedRefusesSymlinksAndFiles(t *testing.T) {
	owner, group := currentAccount(t)
	root := realTemp(t)
	outside := filepath.Join(root, "outside")
	mustOK(t, os.Mkdir(outside, 0o755))

	created := filepath.Join(root, "a", "b")
	mustOK(t, mkdirOwned(created, owner, group, 0o2770))
	info, err := os.Stat(created)
	mustOK(t, err)
	if info.Mode()&os.ModeSetgid == 0 || info.Mode().Perm() != 0o770 {
		t.Fatalf("mode %v", info.Mode())
	}
	mustOK(t, mkdirOwned(created, owner, group, 0o2770))

	planted := filepath.Join(root, "planted")
	mustOK(t, os.Symlink(outside, planted))
	if err := mkdirOwned(planted, owner, group, 0o2770); err == nil {
		t.Fatal("a symlink was adopted")
	}
	if err := mkdirOwned(filepath.Join(planted, "child"), owner, group, 0o2770); err == nil {
		t.Fatal("a symlinked parent was followed")
	}
	if info, _ := os.Stat(outside); info.Mode().Perm() != 0o755 || info.Mode()&os.ModeSetgid != 0 {
		t.Fatalf("the symlink target changed: %v", info.Mode())
	}
	if _, err := os.Lstat(filepath.Join(outside, "child")); err == nil {
		t.Fatal("a directory was created through the symlink")
	}

	file := filepath.Join(root, "file")
	mustOK(t, os.WriteFile(file, nil, 0o600))
	if err := mkdirOwned(file, owner, group, 0o2770); err == nil {
		t.Fatal("a regular file was adopted")
	}
	for _, bad := range []struct{ path, owner, group string }{
		{"relative", owner, group}, {created, "Bad Name", group}, {created, owner, "9"}, {created, "no-such-user-xyz", group},
	} {
		if err := mkdirOwned(bad.path, bad.owner, bad.group, 0o700); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestChownNoFollowKeepsModeAndRefusesSymlinks(t *testing.T) {
	owner, group := currentAccount(t)
	root := realTemp(t)
	dir := filepath.Join(root, "dir")
	file := filepath.Join(dir, "NAS.kdbx")
	mustOK(t, os.Mkdir(dir, 0o750))
	mustOK(t, os.WriteFile(file, nil, 0o640))
	mustOK(t, chownNoFollow(dir, owner, group))
	mustOK(t, chownNoFollow(file, owner, group))
	for path, want := range map[string]os.FileMode{dir: 0o750, file: 0o640} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", path, info, err)
		}
	}
	link := filepath.Join(root, "link")
	mustOK(t, os.Symlink(file, link))
	if err := chownNoFollow(link, owner, group); err == nil {
		t.Fatal("a symlink was chowned")
	}
	fifo := filepath.Join(root, "fifo")
	mustOK(t, unix.Mkfifo(fifo, 0o600))
	if err := chownNoFollow(fifo, owner, group); err == nil {
		t.Fatal("a fifo was chowned")
	}
	for _, err := range []error{
		chownNoFollow("relative", owner, group), chownNoFollow(file, "Bad Name", group),
		chownNoFollow(file, owner, "9"), chownNoFollow(filepath.Join(root, "missing"), owner, group),
	} {
		if err == nil {
			t.Fatal("invalid input accepted")
		}
	}
}

func TestClearDirEmptiesWithoutFollowing(t *testing.T) {
	root := realTemp(t)
	outside := filepath.Join(root, "outside")
	mustOK(t, os.Mkdir(outside, 0o755))
	mustOK(t, os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o600))
	target := filepath.Join(root, "target")
	mustOK(t, os.MkdirAll(filepath.Join(target, "sub", "deeper"), 0o755))
	mustOK(t, os.WriteFile(filepath.Join(target, "sub", "deeper", "f"), nil, 0o600))
	mustOK(t, os.Symlink(outside, filepath.Join(target, "link")))
	mustOK(t, clearDir(target))
	if entries, err := os.ReadDir(target); err != nil || len(entries) != 0 {
		t.Fatalf("%v %v", entries, err)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Fatal("a symlink target was emptied")
	}
	mustOK(t, clearDir(filepath.Join(root, "missing")))

	planted := filepath.Join(root, "planted")
	mustOK(t, os.Symlink(outside, planted))
	if err := clearDir(planted); err == nil {
		t.Fatal("a symlinked directory was emptied")
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Fatal("a symlink target was emptied")
	}
	file := filepath.Join(root, "file")
	mustOK(t, os.WriteFile(file, nil, 0o600))
	if err := clearDir(file); err == nil {
		t.Fatal("a regular file was accepted as a directory")
	}
	if clearDir("/") == nil || clearDir("relative") == nil {
		t.Fatal("root or a relative path was accepted")
	}
}

func TestRootFSCommandDispatch(t *testing.T) {
	owner, group := currentAccount(t)
	s, _, _ := newTestSetup(t)
	root := realTemp(t)
	var stderr strings.Builder
	dir := filepath.Join(root, "made")
	mustOK(t, s.rootFSCommand([]string{"mkdir", "--owner", owner, "--group", group, "--mode", "2770", dir}, &stderr))
	if info, err := os.Stat(dir); err != nil || info.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("%v %v", info, err)
	}
	mustOK(t, os.WriteFile(filepath.Join(dir, "f"), nil, 0o600))
	mustOK(t, s.rootFSCommand([]string{"chown", "--owner", owner, "--group", group, dir}, &stderr))
	mustOK(t, s.rootFSCommand([]string{"clear", dir}, &stderr))
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("not cleared")
	}
	for _, args := range [][]string{
		nil, {"mkdir"}, {"mkdir", dir}, {"mkdir", "--mode", "zz", dir}, {"mkdir", "--mode", "77777", dir}, {"explode", dir},
	} {
		if err := s.rootFSCommand(args, io.Discard); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	s.Euid = func() int { return 1000 }
	mustErr(t, s.rootFSCommand([]string{"clear", dir}, io.Discard), "requires root")
}

func TestHostRootFSEscalatesWhenUnprivileged(t *testing.T) {
	s, runner, _ := newTestSetup(t)
	s.Euid = func() int { return 1000 }
	fs := hostRootFS{s}
	mustOK(t, fs.MkdirOwned("/srv/x", "copyparty", "copyparty", 0o2770))
	mustOK(t, fs.Chown("/srv/x", "nasadmin", "users"))
	mustOK(t, fs.ClearDir("/srv/x"))
	var got []string
	for _, line := range runner.lines() {
		if strings.Contains(line, "root-fs") {
			got = append(got, line)
		}
	}
	want := []string{
		"sudo -n --preserve-env=NAS_OPERATION_COORDINATION_TOKEN -- nas-setup root-fs mkdir --owner copyparty --group copyparty --mode 2770 /srv/x",
		"sudo -n --preserve-env=NAS_OPERATION_COORDINATION_TOKEN -- nas-setup root-fs chown --owner nasadmin --group users /srv/x",
		"sudo -n --preserve-env=NAS_OPERATION_COORDINATION_TOKEN -- nas-setup root-fs clear /srv/x",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%q", got)
	}
}

func TestHostRootFSActsInProcessAsRoot(t *testing.T) {
	owner, group := currentAccount(t)
	s, runner, _ := newTestSetup(t)
	fs := hostRootFS{s}
	dir := filepath.Join(realTemp(t), "d")
	mustOK(t, fs.MkdirOwned(dir, owner, group, 0o700))
	mustOK(t, fs.Chown(dir, owner, group))
	mustOK(t, fs.ClearDir(dir))
	if len(runner.calls) != 0 {
		t.Fatalf("a root setup must not spawn: %v", runner.lines())
	}
}
