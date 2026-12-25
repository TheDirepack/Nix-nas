package appbackup

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

const treeTestChild = "NAS_TEST_BACKUP_TREE"

// inMountNamespace runs the test again as root of its own user and mount
// namespace.
func inMountNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv(treeTestChild) != "" {
		if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); errors.Is(err, os.ErrPermission) {
			t.Skip("this host allows no mounts in a user namespace: ", err)
		} else if err != nil {
			t.Fatal(err)
		}
		return true
	}
	arguments := []string{"-test.run=^" + t.Name() + "$", "-test.v"}
	if directory := flag.Lookup("test.gocoverdir").Value.String(); directory != "" {
		arguments = append(arguments, "-test.gocoverdir="+directory)
	}
	command := exec.CommandContext(t.Context(), os.Args[0], arguments...) // #nosec G204 G702 -- the test itself
	command.Env = append(os.Environ(), treeTestChild+"=1")
	command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getegid(), Size: 1}}}
	output, err := command.CombinedOutput()
	if errors.Is(err, os.ErrPermission) {
		t.Skip("this host allows no user namespace: ", err)
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	return false
}

func writeTreeFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func treeTestMount(t *testing.T, name string, flags uintptr) {
	t.Helper()
	if err := os.MkdirAll(name, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("test", name, "tmpfs", flags, ""); err != nil {
		t.Fatal(err)
	}
}

func TestBuildTreeShowsEachSourceAtItsOwnPath(t *testing.T) {
	if !inMountNamespace(t) {
		return
	}
	// A root of its own, because the owners of the real one are not mapped.
	mountinfo, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	previous, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	// The counters of a coverage run are written after the test.
	t.Cleanup(func() {
		if err := errors.Join(previous.Chdir(), unix.Chroot("."), unix.Unmount("/tmp", unix.MNT_DETACH)); err != nil {
			t.Error(err)
		}
	})
	treeTestMount(t, "/tmp", 0)
	if err := unix.Mount("", "/tmp", "", unix.MS_SHARED, ""); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(unix.Chroot("/tmp"), os.Chdir("/")); err != nil {
		t.Fatal(err)
	}
	const base = "/tank"
	data, snapshot := filepath.Join(base, "data"), filepath.Join(base, "snapshots", "one")
	writeTreeFile(t, filepath.Join(data, "live"), "live")
	writeTreeFile(t, filepath.Join(data, "app", "file"), "torn")
	writeTreeFile(t, filepath.Join(snapshot, "file"), "consistent")
	treeTestMount(t, filepath.Join(data, "nested"), 0)
	writeTreeFile(t, filepath.Join(data, "nested", "file"), "nested")
	writeTreeFile(t, filepath.Join(base, "etc", "single"), "single")
	if err := os.Symlink("data/live", filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	// An application can replace a directory of its own by a link.
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o750); err != nil {
		t.Fatal(err)
	}

	prepared := filepath.Join(base, "paths.json")
	raw, err := json.Marshal([]preparedPath{{Source: snapshot, Target: filepath.Join(data, "app")}})
	if err != nil {
		t.Fatal(err)
	}
	writeTreeFile(t, prepared, string(raw))
	root := filepath.Join(base, "run", "tree")
	var missing []string
	paths := []string{data, filepath.Join(base, "etc", "single"), filepath.Join(base, "link"), filepath.Join(base, "gone")}
	for range 2 { // The second one replaces the first.
		missing = nil
		if err := BuildTree(root, prepared, paths, func(path string) { missing = append(missing, path) }); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(missing, []string{filepath.Join(base, "gone")}) {
		t.Errorf("missing = %q", missing)
	}
	for name, want := range map[string]string{
		"data/live": "live", "data/app/file": "consistent", "data/nested/file": "nested", "etc/single": "single", "link": "live",
	} {
		if content, err := os.ReadFile(filepath.Join(root, base, name)); err != nil || string(content) != want {
			t.Errorf("%s = %q, %v", name, content, err)
		}
	}
	for _, name := range []string{"data/live", "data/nested/file", "etc/single"} {
		if err := os.WriteFile(filepath.Join(root, base, name), []byte("x"), 0o600); !errors.Is(err, unix.EROFS) {
			t.Errorf("writing %s: %v", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "new"), nil, 0o600); !errors.Is(err, unix.EROFS) {
		t.Errorf("writing into the tree: %v", err)
	}

	if err := RemoveTree(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the tree remains: %v", err)
	}
	mounts, err := io.ReadAll(mountinfo)
	if err != nil || strings.Contains(string(mounts), root) || !strings.Contains(string(mounts), filepath.Join(data, "nested")) {
		t.Errorf("mounts after the removal: %s, %v", mounts, err)
	}
	if content, err := os.ReadFile(filepath.Join(data, "app", "file")); err != nil || string(content) != "torn" {
		t.Errorf("the data itself changed: %q, %v", content, err)
	}

	if err := os.RemoveAll(filepath.Join(data, "app")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(data, "app")); err != nil {
		t.Fatal(err)
	}
	directory, err := unix.Open(base, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	tree := &sourceTree{root: directory, mounted: map[string]string{}}
	if err := tree.show(preparedPath{Source: snapshot, Target: "/data/app"}); !errors.Is(err, unix.ELOOP) {
		t.Errorf("a mount through a link: %v", err)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("the link was followed: %v, %v", entries, err)
	}
}
