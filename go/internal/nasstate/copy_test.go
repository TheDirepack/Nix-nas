package nasstate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeAuthority(t *testing.T, root string) (authority, secret string) {
	t.Helper()
	authority = filepath.Join(root, "service", "user.d")
	mustNotFail(t, os.MkdirAll(filepath.Join(authority, "nested"), 0o755))
	mustNotFail(t, os.WriteFile(filepath.Join(authority, "a.conf"), []byte("public\n"), 0o644))
	mustNotFail(t, os.WriteFile(filepath.Join(authority, "nested", "b.conf"), []byte("public\n"), 0o644))
	secret = filepath.Join(root, "root-only-secret")
	mustNotFail(t, os.WriteFile(secret, []byte("ROOT-ONLY-SECRET\n"), 0o600))
	return authority, secret
}

func TestEntrySwappedForSymlinkAfterListingIsRefused(t *testing.T) {
	for _, victim := range []string{"a.conf", "nested"} {
		t.Run(victim, func(t *testing.T) {
			root := t.TempDir()
			authority, secret := makeAuthority(t, root)
			swapped := false
			copyListHook = func(display string, names []string) {
				if swapped || display != authority {
					return
				}
				swapped = true
				target := filepath.Join(authority, victim)
				mustNotFail(t, os.RemoveAll(target))
				destination := secret
				if victim == "nested" {
					destination = root
				}
				mustNotFail(t, os.Symlink(destination, target))
			}
			t.Cleanup(func() { copyListHook = nil })
			output := filepath.Join(root, "copy")
			err := copyAuthority(authority, output)
			if !isStateError(err) || !swapped {
				t.Fatalf("swapped=%v error=%v", swapped, err)
			}
			_ = filepath.WalkDir(output, func(path string, entry os.DirEntry, _ error) error {
				if entry != nil && entry.Type().IsRegular() {
					if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "ROOT-ONLY-SECRET") {
						t.Errorf("secret copied to %s", path)
					}
				}
				return nil
			})
		})
	}
}

func TestAuthorityReplacedBySymlinkIsRefused(t *testing.T) {
	root := t.TempDir()
	authority, secret := makeAuthority(t, root)
	mustNotFail(t, os.Rename(authority, authority+".old"))
	mustNotFail(t, os.Symlink(filepath.Dir(secret), authority))
	if err := copyAuthority(authority, filepath.Join(root, "copy")); !isStateError(err) {
		t.Fatalf("error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "copy")); err == nil {
		t.Fatal("output was created")
	}
}

func TestMissingAuthoritySourceIsReported(t *testing.T) {
	root := t.TempDir()
	mustFail(t, copyAuthority(filepath.Join(root, "absent"), filepath.Join(root, "copy")), "Unsupported authority source")
}

func TestTrustedParentLinkTargetIsWalkedWithTheSameChecks(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "secret-dir")
	mustNotFail(t, os.MkdirAll(filepath.Join(secret, "user.d"), 0o755))
	mustNotFail(t, os.WriteFile(filepath.Join(secret, "user.d", "x.conf"), []byte("ROOT-ONLY-SECRET\n"), 0o644))
	writable := filepath.Join(root, "service-writable")
	mustNotFail(t, os.Mkdir(writable, 0o755))
	mustNotFail(t, os.Chmod(writable, 0o777))
	mustNotFail(t, os.Symlink(secret, filepath.Join(writable, "data")))
	mustNotFail(t, os.Symlink(filepath.Join(writable, "data"), filepath.Join(root, "trusted-link")))
	err := copyAuthority(filepath.Join(root, "trusted-link", "user.d"), filepath.Join(root, "copy"))
	mustFail(t, err, "untrusted symlink")
	if _, statErr := os.Stat(filepath.Join(root, "copy")); statErr == nil {
		t.Fatal("output was created")
	}

	mustNotFail(t, os.Chmod(writable, 0o755))
	mustNotFail(t, os.Remove(filepath.Join(writable, "data")))
	mustNotFail(t, os.MkdirAll(filepath.Join(writable, "data", "user.d"), 0o755))
	mustNotFail(t, os.WriteFile(filepath.Join(writable, "data", "user.d", "x.conf"), []byte("public\n"), 0o644))
	mustNotFail(t, copyAuthority(filepath.Join(root, "trusted-link", "user.d"), filepath.Join(root, "copy")))
	if got, _ := os.ReadFile(filepath.Join(root, "copy", "x.conf")); string(got) != "public\n" {
		t.Fatalf("copied %q", got)
	}
}

func TestSymlinkLoopsAreBounded(t *testing.T) {
	root := t.TempDir()
	mustNotFail(t, os.Symlink(filepath.Join(root, "b"), filepath.Join(root, "a")))
	mustNotFail(t, os.Symlink(filepath.Join(root, "a"), filepath.Join(root, "b")))
	err := copyAuthority(filepath.Join(root, "a", "x"), filepath.Join(root, "copy"))
	mustFail(t, err, "too many symlinks")
}

func TestCopyPreservesTreeContentAndModes(t *testing.T) {
	root := t.TempDir()
	authority, _ := makeAuthority(t, root)
	mustNotFail(t, os.Chmod(filepath.Join(authority, "a.conf"), 0o640))
	output := filepath.Join(root, "out", "copy")
	mustNotFail(t, copyAuthority(authority, output))
	for name, want := range map[string]os.FileMode{"a.conf": 0o640, "nested/b.conf": 0o644} {
		info, err := os.Stat(filepath.Join(output, name))
		mustNotFail(t, err)
		if info.Mode().Perm() != want {
			t.Errorf("%s mode = %o", name, info.Mode().Perm())
		}
	}
	single := filepath.Join(root, "single", "a.conf")
	mustNotFail(t, copyAuthority(filepath.Join(authority, "a.conf"), single))
	if got, _ := os.ReadFile(single); string(got) != "public\n" {
		t.Fatalf("single = %q", got)
	}
}
