package hostfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func TestAMountPointIsEmptyAndClosedToServices(t *testing.T) {
	dir := t.TempDir()
	target := syspath.MustAbs(filepath.Join(dir, "media"))
	reserve := func() error {
		mounted, err := ReserveMountPoint(target, os.Getuid(), os.Getgid())
		if mounted {
			t.Fatal("nothing is mounted here")
		}
		return err
	}
	for range 2 {
		if err := reserve(); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Lstat(target.String()); err != nil || info.Mode() != os.ModeDir|0o555 {
			t.Fatalf("%v, %v", info, err)
		}
	}
	if err := os.Chmod(target.String(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target.String(), "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reserve(); !errors.Is(err, unix.ENOTEMPTY) {
		t.Fatalf("a directory with files: %v", err)
	}
	if err := os.RemoveAll(target.String()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, target.String()); err != nil {
		t.Fatal(err)
	}
	if err := reserve(); err == nil {
		t.Fatal("a link became a mount point")
	}
	if err := Mount("tank/media", storageplanrule.ZFS, target); err == nil || errors.Is(err, unix.EPERM) {
		t.Fatalf("mounting on a link: %v", err)
	}
	if err := Mount("tank/media", storageplanrule.Backend("unknown"), target); err == nil {
		t.Fatal("mounting an unknown backend succeeded")
	}
}
