package main

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
)

// memory stands in for the database. Every call fails while broken is set.
type memory struct {
	mu     sync.Mutex
	files  map[string]string
	broken bool
}

func (m *memory) save(name string, content []byte) error {
	if m.broken {
		return errors.New("disk full")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[name] = string(content)
	return nil
}

func (m *memory) drop(name string) error {
	if m.broken {
		return errors.New("disk full")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.files, name)
	return nil
}

func (m *memory) all() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.files)
}

func mounted(t *testing.T, kept *memory) (repos, remotes string) {
	t.Helper()
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("no /dev/fuse")
	}
	if _, err := exec.LookPath("fusermount3"); err != nil && os.Geteuid() != 0 {
		t.Skip("no fusermount3")
	}
	root := t.TempDir()
	repos, remotes = filepath.Join(root, "repos"), filepath.Join(root, "rclone")
	for _, path := range []string{repos, remotes, filepath.Join(root, "buddy")} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string][]byte{}
	for name, content := range kept.all() {
		files[name] = []byte(content)
	}
	served, err := mount(kept, files, map[backuprule.SecretDir]string{backuprule.Repositories: repos, backuprule.Remotes: remotes, backuprule.Buddies: filepath.Join(root, "buddy")}, os.Geteuid() == 0)
	if err != nil {
		t.Skipf("this environment refuses a FUSE mount: %v", err)
	}
	t.Cleanup(served.close)
	return repos, remotes
}

func read(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func refused(t *testing.T, what string, err error, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: %v, want %v", what, err, want)
	}
}

// replaceLikeCockpit is cockpit.file().replace(): write beside, then rename, or
// link when the file must not exist yet.
func replaceLikeCockpit(path, content string, absent bool) error {
	temporary := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"-ab_9XYZw")
	file, err := os.OpenFile(temporary, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	defer os.Remove(temporary)
	if _, err := file.WriteString(content); err != nil {
		return err
	}
	if err := errors.Join(file.Chmod(0o644), file.Sync()); err != nil {
		return err
	}
	if absent {
		return os.Link(temporary, path)
	}
	return os.Rename(temporary, path)
}

func TestCockpitCreatesReplacesAndRemovesASecret(t *testing.T) {
	kept := &memory{files: map[string]string{"old.key": "first"}}
	repos, _ := mounted(t, kept)
	key := filepath.Join(repos, "nas.key")
	if output, err := exec.Command("install", "-d", "-m", "0700", repos).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	if err := replaceLikeCockpit(key, "secret", true); err != nil {
		t.Fatal(err)
	}
	refused(t, "a second creation", replaceLikeCockpit(key, "other", true), os.ErrExist)
	if err := replaceLikeCockpit(key, "changed", false); err != nil {
		t.Fatal(err)
	}
	if read(t, key) != "changed" || kept.all()["nas.key"] != "changed" || read(t, filepath.Join(repos, "old.key")) != "first" {
		t.Fatalf("kept: %v", kept.all())
	}
	info, err := os.Stat(key)
	if err != nil || info.Mode() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	if err := os.Remove(filepath.Join(repos, "old.key")); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(repos)
	if err != nil || len(entries) != 1 || len(kept.all()) != 1 {
		t.Fatalf("%v %v %v", entries, kept.all(), err)
	}
}

func TestRcloneReplacesItsConfiguration(t *testing.T) {
	kept := &memory{files: map[string]string{"rclone.conf": "[a]"}}
	_, remotes := mounted(t, kept)
	config := filepath.Join(remotes, "rclone.conf")
	if err := os.WriteFile(config+"123", []byte("[b]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(config+".old456", nil, 0o600), os.Rename(config, config+".old456")); err != nil {
		t.Fatal(err)
	}
	if kept.all()["rclone.conf"] != "[a]" {
		t.Fatal("the old configuration is lost before the new one is published")
	}
	if err := errors.Join(os.Rename(config+"123", config), os.Remove(config+".old456")); err != nil {
		t.Fatal(err)
	}
	if read(t, config) != "[b]" || kept.all()["rclone.conf"] != "[b]" {
		t.Fatalf("%v", kept.all())
	}
}

func TestTheRealRcloneKeepsItsRemotes(t *testing.T) {
	if _, err := exec.LookPath("rclone"); err != nil {
		t.Skip("no rclone")
	}
	kept := &memory{files: map[string]string{}}
	_, remotes := mounted(t, kept)
	config := filepath.Join(remotes, "rclone.conf")
	for _, name := range []string{"first", "second"} {
		command := exec.Command("rclone", "--config", config, "config", "create", "--non-interactive", name, "webdav", "url=http://127.0.0.1:9/"+name, "vendor=other")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
	}
	for _, name := range []string{"first", "second"} {
		if content := read(t, config); !strings.Contains(content, "url = http://127.0.0.1:9/"+name) || kept.all()["rclone.conf"] != content {
			t.Fatalf("%q, kept %q", content, kept.all())
		}
	}
	entries, err := os.ReadDir(remotes)
	if err != nil || len(entries) != 1 {
		t.Fatalf("%v %v", entries, err)
	}
}

func TestAnythingElseIsRefused(t *testing.T) {
	kept := &memory{files: map[string]string{"nas.key": "secret"}}
	repos, remotes := mounted(t, kept)
	key := filepath.Join(repos, "nas.key")
	write := func(path string) error { return os.WriteFile(path, []byte("x"), 0o600) }
	refused(t, "a write in place", write(key), os.ErrPermission)
	refused(t, "a foreign name", write(filepath.Join(repos, "notes")), os.ErrPermission)
	refused(t, "a permanent name", write(filepath.Join(repos, "new.key")), os.ErrPermission)
	refused(t, "a repository beside rclone", write(filepath.Join(remotes, ".nas.key-abcdefgh")), os.ErrPermission)
	refused(t, "a wider mode", os.Chmod(key, 0o644), os.ErrPermission)
	refused(t, "a wider directory", os.Chmod(repos, 0o755), os.ErrPermission)
	if err := os.Mkdir(filepath.Join(repos, "sub"), 0o700); err == nil {
		t.Fatal("a directory was created")
	}
	if err := os.Symlink(key, filepath.Join(repos, "link.key")); err == nil {
		t.Fatal("a symbolic link was created")
	}
	refused(t, "a move to the other directory", os.Rename(key, filepath.Join(remotes, "rclone.conf")), syscall.EXDEV)
	large := filepath.Join(repos, ".large.key-abcdefgh")
	refused(t, "a large file", os.WriteFile(large, bytes.Repeat([]byte("x"), backuprule.MaxSecretFile+1), 0o600), syscall.EFBIG)
	for index := 0; ; index++ {
		err := write(filepath.Join(repos, fmt.Sprintf(".a.key-%08d", index)))
		if err != nil {
			refused(t, "too many files", err, syscall.ENOSPC)
			if index != backuprule.MaxTemporary-1 {
				t.Fatalf("%d temporary files", index)
			}
			break
		}
	}
	if read(t, key) != "secret" || len(kept.all()) != 1 {
		t.Fatalf("%v", kept.all())
	}
}

// hangar-buddy is a Python program: mkstemp, then os.replace.
func TestABuddyKeepsItsFilesApartFromARepositoryWithTheSameID(t *testing.T) {
	kept := &memory{files: map[string]string{"anna.json": "repository", "_buddy._host.json": "host"}}
	repos, _ := mounted(t, kept)
	buddies := filepath.Join(filepath.Dir(repos), "buddy")
	if read(t, filepath.Join(buddies, "_host.json")) != "host" {
		t.Fatal("the kept file is not shown")
	}
	write := func(directory, name, content string) error {
		temporary := filepath.Join(directory, ".tmp-a1b2_c3d")
		if err := os.WriteFile(temporary, []byte(content), 0o600); err != nil {
			return err
		}
		return os.Rename(temporary, filepath.Join(directory, name))
	}
	if err := errors.Join(write(buddies, "anna.json", "buddy"), write(buddies, "_host.json", "new"), write(repos, "anna.pem", "certificate")); err != nil {
		t.Fatal(err)
	}
	if got := kept.all(); got["anna.json"] != "repository" || got["_buddy.anna.json"] != "buddy" || got["_buddy._host.json"] != "new" || got["anna.pem"] != "certificate" {
		t.Fatalf("%v", got)
	}
	refused(t, "a password beside the buddies", write(buddies, "anna.key", "x"), os.ErrPermission)
	refused(t, "a buddy's host file in the repositories", write(repos, "_host.json", "x"), os.ErrPermission)
	if err := os.Remove(filepath.Join(buddies, "anna.json")); err != nil {
		t.Fatal(err)
	}
	if got := kept.all(); got["anna.json"] != "repository" || got["_buddy.anna.json"] != "" {
		t.Fatalf("%v", got)
	}
}

func TestAWriteThatIsNotSavedFails(t *testing.T) {
	kept := &memory{files: map[string]string{"nas.key": "secret"}, broken: true}
	repos, _ := mounted(t, kept)
	key := filepath.Join(repos, "nas.key")
	refused(t, "a replacement", replaceLikeCockpit(key, "lost", false), syscall.EIO)
	refused(t, "a removal", os.Remove(key), syscall.EIO)
	if read(t, key) != "secret" {
		t.Fatal("the version that was not saved is shown")
	}
}

func TestTheDatabaseKeepsTheFiles(t *testing.T) {
	program, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("no keepassxc-cli")
	}
	t.Setenv("HOME", t.TempDir())
	path := filepath.Join(t.TempDir(), "secrets.kdbx")
	open := func(key string) (*store, map[string][]byte, error) {
		kept := &store{program: program, database: path, password: []byte(strings.Repeat(key, 64))}
		files, err := kept.open()
		return kept, files, err
	}
	kept, files, err := open("a")
	if err != nil || len(files) != 0 {
		t.Fatalf("%v %v", files, err)
	}
	binary := []byte("line\n\x00\xff")
	if err := errors.Join(kept.save("nas.key", []byte("first")), kept.save("nas.key", binary), kept.save("rclone.conf", []byte("[a]")),
		kept.save("gone.json", []byte("{}")), kept.drop("gone.json")); err != nil {
		t.Fatal(err)
	}
	if _, files, err = open("a"); err != nil || len(files) != 2 || !bytes.Equal(files["nas.key"], binary) || string(files["rclone.conf"]) != "[a]" {
		t.Fatalf("%q %v", files, err)
	}
	if _, _, err := open("b"); !errors.Is(err, errWrongKey) {
		t.Fatalf("a wrong key: %v", err)
	}
}

func TestEveryFileComesBackInItsDirectory(t *testing.T) {
	for _, file := range []struct {
		kind backuprule.SecretDir
		name string
	}{
		{backuprule.Repositories, "buddy.json"}, {backuprule.Repositories, "buddy.key"}, {backuprule.Repositories, "buddy.pem"},
		{backuprule.Repositories, "host.json"}, {backuprule.Buddies, "host.json"}, {backuprule.Buddies, "buddy.json"},
		{backuprule.Remotes, "rclone.conf"},
	} {
		if !backuprule.PermanentName(file.kind, file.name) {
			t.Fatalf("%s is no name in directory %v", file.name, file.kind)
		}
		kept := keptName(file.kind, file.name)
		if kind, ok := directoryOf(kept); !ok || kind != file.kind || shownName(kept) != file.name {
			t.Errorf("%s of directory %v comes back in %v (%v)", file.name, file.kind, kind, ok)
		}
	}
	if backuprule.PermanentName(backuprule.Repositories, "_buddy.json") {
		t.Error("a repository can have the prefix of the buddies")
	}
}
