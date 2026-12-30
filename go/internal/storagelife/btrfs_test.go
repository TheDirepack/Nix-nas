package storagelife

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
)

func btrfsFixture(t *testing.T, blkidOut, showOut, dfOut string) (app, string) {
	t.Helper()
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	t.Setenv("NAS_BTRFS_TEST_TRACE", trace)
	t.Setenv("NAS_BTRFS_TEST_BLKID", blkidOut)
	t.Setenv("NAS_BTRFS_TEST_SHOW", showOut)
	t.Setenv("NAS_BTRFS_TEST_DF", dfOut)
	t.Setenv("NAS_BTRFS_TEST_GROUPS", "users nas-administrators")
	t.Setenv("NAS_BTRFS_TEST_FAIL_TOOL", "")

	s := settings{
		Backend: "btrfs", Pool: "tank", Volume: "tank/nas", Mountpoint: filepath.Join(dir, "mnt"),
		Cipher: "aes-xts-plain64", KeyFile: filepath.Join(dir, "key"),
		FingerprintProperty: "org.nixos:keystore-sha256",
	}
	script := `#!/bin/sh
tool="${0##*/}"
printf '%s %s\n' "$tool" "$*" >> "$NAS_BTRFS_TEST_TRACE"
if [ "$NAS_BTRFS_TEST_FAIL_TOOL" = "$tool" ]; then
  exit 1
fi
case "$tool" in
  id)
    printf '%s\n' "$NAS_BTRFS_TEST_GROUPS"
    ;;
  blkid)
    printf '%s' "$NAS_BTRFS_TEST_BLKID"
    ;;
  btrfs)
    case "$1 $2" in
      "filesystem show") printf '%s' "$NAS_BTRFS_TEST_SHOW" ;;
      "filesystem df") printf '%s' "$NAS_BTRFS_TEST_DF" ;;
    esac
    ;;
  mount)
    case "$NAS_BTRFS_TEST_REFUSE_RW $*" in
      "1 "*remount,rw*) exit 32 ;;
    esac
    touch "$NAS_BTRFS_TEST_TRACE.mounted"
    ;;
  umount)
    rm -f "$NAS_BTRFS_TEST_TRACE.mounted"
    ;;
  mountpoint)
    [ -f "$NAS_BTRFS_TEST_TRACE.mounted" ] || exit 1
    ;;
esac
`
	for _, tool := range []struct {
		name string
		p    *cmdexec.Program
	}{
		{"btrfs", &s.Btrfs}, {"cryptsetup", &s.Cryptsetup}, {"mount", &s.Mount}, {"umount", &s.Umount},
		{"blkid", &s.Blkid}, {"mountpoint", &s.MountpointTool}, {"install", &s.Install},
		{"nas-secrets", &s.NasSecrets}, {"id", &s.ID},
	} {
		path := filepath.Join(dir, tool.name)
		if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		*tool.p = cmdexec.Program(path)
	}
	return app{settings: s, runner: &cmdexec.OS{}}, trace
}

func TestBtrfsUnlockDegradedMountPolicy(t *testing.T) {
	blkidOut := "DEVNAME=/dev/vdb\nTYPE=btrfs\nUUID=aaaa-bbbb\nLABEL=tank\n\n"
	dfRaid1 := "Data, RAID1: total=1.00GiB, used=128.00MiB\nMetadata, RAID1: total=256.00MiB, used=112.00KiB\n"

	t.Run("2-disk raid1 with 1 missing stays degraded ro", func(t *testing.T) {
		showOut := "Label: 'tank'  uuid: aaaa\n\tTotal devices 2 FS bytes used 128MiB\n\tdevid 1 size 10GiB used 1GiB path /dev/vdb\n\t*** Some devices missing\n"
		a, trace := btrfsFixture(t, blkidOut, showOut, dfRaid1)
		if err := a.btrfsUnlock(context.Background()); err != nil {
			t.Fatalf("unlock failed: %v", err)
		}
		raw, err := os.ReadFile(trace)
		if err != nil {
			t.Fatal(err)
		}
		got := string(raw)
		if !strings.Contains(got, "btrfs filesystem show /dev/vdb\n") {
			t.Fatalf("expected filesystem lookup by device, got:\n%s", got)
		}
		if !strings.Contains(got, "mount -t btrfs -o degraded,ro,noatime,compress=zstd,space_cache=v2,subvol=nas -- /dev/vdb") {
			t.Fatalf("expected degraded,ro mount, got:\n%s", got)
		}
		if strings.Contains(got, "remount,rw") {
			t.Fatalf("2-disk raid1 missing a disk must NOT remount rw:\n%s", got)
		}
	})

	t.Run("3-disk raid1 with 1 missing remounts degraded rw", func(t *testing.T) {
		showOut := "Label: 'tank'  uuid: aaaa\n\tTotal devices 3 FS bytes used 128MiB\n\tdevid 1 size 10GiB used 1GiB path /dev/vdb\n\tdevid 2 size 10GiB used 1GiB path /dev/vdc\n\t*** Some devices missing\n"
		a, trace := btrfsFixture(t, blkidOut, showOut, dfRaid1)
		if err := a.btrfsUnlock(context.Background()); err != nil {
			t.Fatalf("unlock failed: %v", err)
		}
		raw, err := os.ReadFile(trace)
		if err != nil {
			t.Fatal(err)
		}
		got := string(raw)
		if !strings.Contains(got, "mount -t btrfs -o degraded,ro,") || !strings.Contains(got, "mount -o remount,rw ") {
			t.Fatalf("expected degraded,ro probe followed by remount,rw:\n%s", got)
		}
	})

	t.Run("3-disk raid1 stays readable when the kernel refuses rw", func(t *testing.T) {
		showOut := "Label: 'tank'  uuid: aaaa\n\tTotal devices 3 FS bytes used 128MiB\n\tdevid 1 size 10GiB used 1GiB path /dev/vdb\n\tdevid 2 size 10GiB used 1GiB path /dev/vdc\n\t*** Some devices missing\n"
		a, trace := btrfsFixture(t, blkidOut, showOut, "Data, single: total=8MiB, used=1MiB\n"+dfRaid1)
		t.Setenv("NAS_BTRFS_TEST_REFUSE_RW", "1")
		if err := a.btrfsUnlock(context.Background()); err != nil {
			t.Fatalf("unlock failed: %v", err)
		}
		raw, err := os.ReadFile(trace)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(raw); !strings.Contains(got, "remount,rw") || strings.Contains(got, "umount") {
			t.Fatalf("expected the read-only mount to stay:\n%s", got)
		}
	})

	t.Run("3-disk raid1 with 2 missing refuses and unmounts", func(t *testing.T) {
		showOut := "Label: 'tank'  uuid: aaaa\n\tTotal devices 3 FS bytes used 128MiB\n\tdevid 1 size 10GiB used 1GiB path /dev/vdb\n\t*** Some devices missing\n"
		a, trace := btrfsFixture(t, blkidOut, showOut, dfRaid1)
		if err := a.btrfsUnlock(context.Background()); err == nil || !strings.Contains(err.Error(), "refusing degraded mount") {
			t.Fatalf("expected refusal, got: %v", err)
		}
		raw, err := os.ReadFile(trace)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "umount -- ") {
			t.Fatalf("expected unmount after refusal:\n%s", raw)
		}
	})

	t.Run("healthy pool mounts normal rw and is idempotent when already mounted", func(t *testing.T) {
		showOut := "Label: 'tank'  uuid: aaaa\n\tTotal devices 2 FS bytes used 128MiB\n\tdevid 1 size 10GiB used 1GiB path /dev/vdb\n\tdevid 2 size 10GiB used 1GiB path /dev/vdc\n"
		a, trace := btrfsFixture(t, blkidOut, showOut, dfRaid1)
		if err := a.btrfsUnlock(context.Background()); err != nil {
			t.Fatalf("unlock failed: %v", err)
		}
		raw, err := os.ReadFile(trace)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "mount -t btrfs -o rw,noatime,compress=zstd,space_cache=v2,subvol=nas -- /dev/vdb") {
			t.Fatalf("expected normal rw mount:\n%s", raw)
		}
		// Second unlock sees mountpoint already mounted and returns nil immediately.
		if err := a.btrfsUnlock(context.Background()); err != nil {
			t.Fatalf("idempotent unlock failed: %v", err)
		}
	})

	t.Run("no btrfs devices and error paths", func(t *testing.T) {
		a, _ := btrfsFixture(t, "", "", "")
		if err := a.btrfsUnlock(context.Background()); err == nil || !strings.Contains(err.Error(), "no Btrfs devices") {
			t.Fatalf("expected no devices error, got %v", err)
		}
		t.Setenv("NAS_BTRFS_TEST_FAIL_TOOL", "blkid")
		if err := a.btrfsUnlock(context.Background()); err == nil {
			t.Fatal("expected blkid failure")
		}
		// Encrypted LUKS2 devices require a valid staged root key file.
		luksOut := "DEVNAME=/dev/vdb\nTYPE=crypto_LUKS\nUUID=11111111-1111-1111-1111-111111111111\nLABEL=tank\n\n"
		aEnc, _ := btrfsFixture(t, luksOut, "", "")
		if err := aEnc.btrfsUnlock(context.Background()); err == nil {
			t.Fatal("expected staged key error when key file is absent")
		}
	})
}

func TestBtrfsLockCreateExportAndHelpers(t *testing.T) {
	a, _ := btrfsFixture(t, "DEVNAME=/dev/vdb\nTYPE=btrfs\nUUID=aaaa\nLABEL=tank\n\n", "", "")
	if err := a.btrfsLock(context.Background()); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatalf("expected plain pool lock refusal, got %v", err)
	}
	if err := a.btrfsMountExisting(context.Background()); err != nil {
		t.Fatalf("btrfsMountExisting: %v", err)
	}

	// btrfsCreate checks admin membership and calls btrfsUnlock.
	showOut := "Label: 'tank'  uuid: aaaa\n\tTotal devices 1 FS bytes used 128MiB\n\tdevid 1 size 10GiB used 1GiB path /dev/vdb\n"
	aCreate, _ := btrfsFixture(t, "DEVNAME=/dev/vdb\nTYPE=btrfs\nUUID=aaaa\nLABEL=tank\n\n", showOut, "")
	if err := aCreate.btrfsCreate(context.Background()); err != nil {
		t.Fatalf("btrfsCreate as admin failed: %v", err)
	}
	t.Setenv("NAS_BTRFS_TEST_GROUPS", "users")
	if err := aCreate.btrfsCreate(context.Background()); err == nil {
		t.Fatal("expected btrfsCreate refusal for non-admin")
	}
	if err := aCreate.btrfsExport(context.Background(), "/tmp/out"); err == nil || !strings.Contains(err.Error(), "administrator") {
		t.Fatalf("expected btrfsExport admin refusal, got %v", err)
	}
	t.Setenv("NAS_BTRFS_TEST_GROUPS", "users nas-administrators")
	if err := aCreate.btrfsExport(context.Background(), "/tmp/out"); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatalf("expected btrfsExport plain refusal, got %v", err)
	}

	luksOut := "DEVNAME=/dev/vdb\nTYPE=crypto_LUKS\nUUID=11111111-1111-1111-1111-111111111111\nLABEL=tank\n\n"
	a, trace := btrfsFixture(t, luksOut, "", "")
	if err := os.WriteFile(trace+".mounted", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.btrfsLock(context.Background()); err != nil {
		t.Fatalf("btrfsLock failed: %v", err)
	}
	raw, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	if !strings.Contains(got, "nas-secrets stop") || !strings.Contains(got, "umount -- ") {
		t.Fatalf("expected stop + umount, got:\n%s", got)
	}

	// validUUID edge cases.
	if validUUID("") || validUUID("-abc") || validUUID("xyz!") || !validUUID("11111111-abcd-ABCD-0123") {
		t.Fatal("validUUID edge cases failed")
	}
	// retryRoot cancels cleanly on canceled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	t.Setenv("NAS_BTRFS_TEST_FAIL_TOOL", "umount")
	if err := a.retryRoot(ctx, a.cfg().Umount, "--", a.cfg().Mountpoint); err == nil {
		t.Fatal("expected canceled retryRoot error")
	}
}

func TestBtrfsSettingsValidation(t *testing.T) {
	s := settings{
		Backend: "btrfs", Pool: "tank", Volume: "tank/nas", Mountpoint: "/tank",
		Cipher: "aes-xts-plain64", KeyFile: "/run/nas-secret-runtime/live/storage/key",
		FingerprintProperty: "org.nixos:keystore-sha256",
	}
	if err := s.validate(); err != nil {
		t.Fatalf("valid btrfs settings rejected: %v", err)
	}
	s.Cipher = "aes-256-gcm"
	if err := s.validate(); err == nil {
		t.Fatal("ZFS cipher accepted for btrfs settings")
	}
	s.Backend = "ext4"
	if err := s.validate(); err == nil {
		t.Fatal("unknown backend accepted")
	}
}
