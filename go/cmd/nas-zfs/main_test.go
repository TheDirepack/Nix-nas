package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
)

func TestInvalidConfigurationNeverInvokesZFS(t *testing.T) {
	cases := []struct{ pool, dataset, mount string }{
		{"-tank", "-tank/nas", "/tank"},
		{"tank", "other/nas", "/tank"},
		{"tank", "tank/nas@snapshot", "/tank"},
		{"tank", "tank/nas#bookmark", "/tank"},
		{"tank", "tank/../nas", "/tank"},
		{"tank", "tank//nas", "/tank"},
		{"tank", "tank/nas", "/"},
		{"tank", "tank/nas", "relative"},
		{"tank", "tank/nas", "/tank/../elsewhere"},
		{"tank", "tank/nas", "/tank\nelsewhere"},
	}
	for _, c := range cases {
		t.Run(c.dataset+":"+c.mount, func(t *testing.T) {
			a, trace := fixture(t)
			a.Pool, a.Dataset, a.Mountpoint = c.pool, c.dataset, c.mount
			raw, err := json.Marshal(a.settings)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("NAS_ZFS_CONFIG", string(raw))
			if status := run([]string{"nas-zfs-lock"}); status != 1 {
				t.Fatalf("invalid configuration: exit %d", status)
			}
			if _, err := os.Stat(trace); !os.IsNotExist(err) {
				t.Fatalf("invalid configuration reached a host command: %v", err)
			}
		})
	}
}

func TestLockStopsWritersBeforeUnmountAndUnload(t *testing.T) {
	a, trace := fixture(t)
	if err := a.lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTrace(t, trace, []string{
		"zfs get -H -o value encryption tank/nas",
		"nas-secrets stop",
		"zfs get -H -o value mounted tank/nas",
		"zfs unmount tank/nas",
		"zfs get -H -o value mounted tank/nas",
		"zfs get -H -o value keystatus tank/nas",
		"zfs unload-key -r tank/nas",
		"zfs get -H -o value keystatus tank/nas",
	})
}

func TestLockFailsWhenStateCannotBeConfirmed(t *testing.T) {
	for _, tc := range []struct{ name, property, state, unchanged string }{
		{"unknown mount", "mounted", "unknown", ""},
		{"empty mount", "mounted", "", ""},
		{"multiline mount", "mounted", "no\nyes", ""},
		{"unknown key", "keystatus", "unknown", ""},
		{"empty key", "keystatus", "", ""},
		{"multiline key", "keystatus", "unavailable\navailable", ""},
		{"unmount had no effect", "mounted", "yes", "unmount"},
		{"unload had no effect", "keystatus", "available", "unload-key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := fixture(t)
			t.Setenv("NAS_ZFS_TEST_PROPERTY", tc.property)
			t.Setenv("NAS_ZFS_TEST_VALUE", tc.state)
			t.Setenv("NAS_ZFS_TEST_UNCHANGED", tc.unchanged)
			if err := a.lock(context.Background()); err == nil || !strings.Contains(err.Error(), tc.property) {
				t.Fatalf("want a %s error, got %v", tc.property, err)
			}
		})
	}
}

func TestLockAcceptsAnAlreadyUnmountedDatasetWithNoLoadedKey(t *testing.T) {
	a, trace := fixture(t)
	t.Setenv("NAS_ZFS_TEST_MOUNTED", "no")
	t.Setenv("NAS_ZFS_TEST_PROPERTY", "keystatus")
	t.Setenv("NAS_ZFS_TEST_VALUE", "unavailable")
	if err := a.lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTrace(t, trace, []string{
		"zfs get -H -o value encryption tank/nas",
		"nas-secrets stop",
		"zfs get -H -o value mounted tank/nas",
		"zfs get -H -o value keystatus tank/nas",
	})
}

func TestUnlockRejectsWrongMountpointBeforeReadingKey(t *testing.T) {
	a, trace := fixture(t)
	a.Mountpoint = "/wrong"
	if err := a.unlock(context.Background()); err == nil || !strings.Contains(err.Error(), "mountpoint") {
		t.Fatalf("want mountpoint rejection, got %v", err)
	}
	assertTrace(t, trace, []string{
		"zpool list -H -o name tank",
		"zfs get -H -o value encryption tank/nas",
		"zfs get -H -o value mountpoint tank/nas",
	})
}

func TestUnlockMountsUnencryptedDatasetWithoutAKey(t *testing.T) {
	a, trace := fixture(t)
	t.Setenv("NAS_ZFS_TEST_ENCRYPTION", "off")
	t.Setenv("NAS_ZFS_TEST_MOUNTED", "no")
	if err := a.unlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTrace(t, trace, []string{
		"zpool list -H -o name tank",
		"zfs get -H -o value encryption tank/nas",
		"zfs get -H -o value mountpoint tank/nas",
		"zfs get -H -o value mounted tank/nas",
		"zfs mount tank/nas",
		"zfs list -H -r -t filesystem -o canmount,mounted,keystatus,mountpoint,name tank/nas",
		"mountpoint --quiet -- /tank",
	})
}

func TestUnlockMountsChildDatasets(t *testing.T) {
	a, trace := fixture(t)
	t.Setenv("NAS_ZFS_TEST_ENCRYPTION", "off")
	t.Setenv("NAS_ZFS_TEST_CHILDREN", "on\tyes\tavailable\t/tank\ttank/nas\n"+
		"on\tno\tavailable\t/tank/photos\ttank/nas/photos\n"+
		"on\tno\tunavailable\t/tank/private\ttank/nas/private\n"+
		"noauto\tno\tavailable\t/tank/old\ttank/nas/old\n"+
		"on\tno\tavailable\tlegacy\ttank/nas/legacy")
	if err := a.unlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if mounts := strings.Count(string(calls), "zfs mount "); mounts != 1 || !strings.Contains(string(calls), "zfs mount tank/nas/photos\n") {
		t.Fatalf("calls:\n%s", calls)
	}
}

func TestUnlockImportsAnExportedPoolWithoutMountingOrForcing(t *testing.T) {
	a, trace := fixture(t)
	t.Setenv("NAS_ZFS_TEST_EXPORTED", "1")
	t.Setenv("NAS_ZFS_TEST_ENCRYPTION", "off")
	if err := a.unlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTrace(t, trace, []string{
		"zpool list -H -o name tank",
		"zpool import -N tank",
		"zfs get -H -o value encryption tank/nas",
		"zfs get -H -o value mountpoint tank/nas",
		"zfs get -H -o value mounted tank/nas",
		"zfs list -H -r -t filesystem -o canmount,mounted,keystatus,mountpoint,name tank/nas",
		"mountpoint --quiet -- /tank",
	})
}

func TestUnlockTreatsConcurrentImportAsSuccess(t *testing.T) {
	a, trace := fixture(t)
	t.Setenv("NAS_ZFS_TEST_EXPORTED", "1")
	t.Setenv("NAS_ZFS_TEST_IMPORT_RACE", "1")
	t.Setenv("NAS_ZFS_TEST_RACED", trace+".raced")
	t.Setenv("NAS_ZFS_TEST_ENCRYPTION", "off")
	if err := a.unlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTrace(t, trace, []string{
		"zpool list -H -o name tank",
		"zpool import -N tank",
		"zpool list -H -o name tank",
		"zfs get -H -o value encryption tank/nas",
		"zfs get -H -o value mountpoint tank/nas",
		"zfs get -H -o value mounted tank/nas",
		"zfs list -H -r -t filesystem -o canmount,mounted,keystatus,mountpoint,name tank/nas",
		"mountpoint --quiet -- /tank",
	})
}

func TestUnlockFailsWhenImportFailsAndPoolStaysAbsent(t *testing.T) {
	a, trace := fixture(t)
	t.Setenv("NAS_ZFS_TEST_EXPORTED", "1")
	t.Setenv("NAS_ZFS_TEST_IMPORT_RACE", "2")
	t.Setenv("NAS_ZFS_TEST_RACED", trace+".raced")
	t.Setenv("NAS_ZFS_TEST_ENCRYPTION", "off")
	err := a.unlock(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unable to import ZFS pool") {
		t.Fatalf("want import failure, got %v", err)
	}
	assertTrace(t, trace, []string{
		"zpool list -H -o name tank",
		"zpool import -N tank",
		"zpool list -H -o name tank",
	})
}

func fixture(t *testing.T) (app, string) {
	t.Helper()
	dir := t.TempDir()
	trace := filepath.Join(dir, "trace")
	t.Setenv("NAS_ZFS_TEST_TRACE", trace)
	s := settings{
		Pool: "tank", Dataset: "tank/nas", Mountpoint: "/tank",
		Algorithm: "aes-256-gcm", KeyFile: filepath.Join(dir, "key"),
		FingerprintProperty: "org.nixos:keystore-sha256",
	}
	for _, tool := range []struct {
		name string
		p    *cmdexec.Program
	}{{"zfs", &s.ZFS}, {"zpool", &s.Zpool}, {"nas-secrets", &s.NasSecrets}, {"mountpoint", &s.MountpointTool}} {
		path := filepath.Join(dir, tool.name)
		script := `#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$NAS_ZFS_TEST_TRACE"
if [ "${0##*/}:$1" = zpool:import ] && [ -n "$NAS_ZFS_TEST_IMPORT_RACE" ]; then
  [ "$NAS_ZFS_TEST_IMPORT_RACE" = 1 ] && touch "$NAS_ZFS_TEST_RACED"
  exit 1
fi
[ "${0##*/}:$1" = zpool:list ] && [ -n "$NAS_ZFS_TEST_EXPORTED" ] && [ ! -f "$NAS_ZFS_TEST_RACED" ] && exit 1
if [ "${0##*/}" = zfs ] && [ "$1" = get ] && [ "$5" = "$NAS_ZFS_TEST_PROPERTY" ]; then
  printf '%s\n' "$NAS_ZFS_TEST_VALUE"
  exit 0
fi
[ "${0##*/}:$1" = zfs:list ] && printf '%s\n' "$NAS_ZFS_TEST_CHILDREN"
case "$1:$5" in
  get:encryption) echo "${NAS_ZFS_TEST_ENCRYPTION:-aes-256-gcm}" ;;
  get:mounted) if [ -f "$NAS_ZFS_TEST_TRACE.unmounted" ]; then echo no; else echo "${NAS_ZFS_TEST_MOUNTED:-yes}"; fi ;;
  get:mountpoint) echo /tank ;;
  get:keystatus) if [ -f "$NAS_ZFS_TEST_TRACE.unloaded" ]; then echo unavailable; else echo available; fi ;;
  unmount:*) if [ "$NAS_ZFS_TEST_UNCHANGED" != unmount ]; then touch "$NAS_ZFS_TEST_TRACE.unmounted"; fi ;;
  unload-key:*) if [ "$NAS_ZFS_TEST_UNCHANGED" != unload-key ]; then touch "$NAS_ZFS_TEST_TRACE.unloaded"; fi ;;
esac
`
		if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		*tool.p = cmdexec.Program(path)
	}
	return app{settings: s, runner: &cmdexec.OS{}}, trace
}

func assertTrace(t *testing.T, path string, want []string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(strings.TrimSpace(string(data)), "\n"); !reflect.DeepEqual(got, want) {
		t.Fatalf("command order = %q, want %q", got, want)
	}
}

func TestRecoveryPublisherPreservesPreviousKeyOnInvalidInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recovery")
	key := strings.Repeat("CD", 32)
	if err := publishRecoveryKey(path, strings.NewReader(key), os.Geteuid(), os.Getegid()); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{key[:63], key + "\n", strings.Repeat("g", 64)} {
		if err := publishRecoveryKey(path, strings.NewReader(invalid), os.Geteuid(), os.Getegid()); err == nil {
			t.Fatal("publisher accepted malformed key")
		}
		raw, err := os.ReadFile(path)
		if err != nil || string(raw) != key {
			t.Fatalf("previous recovery key lost: %v", err)
		}
	}
	if err := publishRecoveryKey(filepath.Join(path, "missing"), strings.NewReader(key), os.Geteuid(), os.Getegid()); err == nil {
		t.Fatal("publisher accepted a non-directory parent")
	}
}

func TestRecoveryPublisherRejectsRelativePath(t *testing.T) {
	if code := run([]string{"--publish-recovery-key", "relative"}); code != 1 {
		t.Fatalf("publisher exit = %d", code)
	}
}

func TestTerminationEndsTheRetryWithTheSignalStatus(t *testing.T) {
	ctx, cancel, signals := watchSignals()
	defer releaseSignals(cancel, signals)
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
	if status, ok := asExit(context.Cause(ctx)); !ok || status != 128+exitError(syscall.SIGTERM) {
		t.Fatalf("cause: %v", context.Cause(ctx))
	}
	if err := waitRetry(ctx); err == nil {
		t.Fatal("a cancelled wait must not ask for another attempt")
	}
}

func TestExistingDatasetsKeepTheirTreeBelowTheTarget(t *testing.T) {
	listing := "on\t-\t/mnt/tank\ttank\n" +
		"on\tavailable\t/mnt/tank/media\ttank/media\n" +
		"on\tunavailable\t/mnt/tank/media/private\ttank/media/private\n" +
		"off\t-\t/mnt/tank/media/group\ttank/media/group\n" +
		"on\t-\tlegacy\ttank/media/system\n" +
		"on\t-\t/tank\ttank/nas\non\t-\t/tank/x\ttank/nas/x\non\t-\t/mnt/tank/nas2\ttank/nas2\n"
	want := []placement{
		{"tank", "/tank/shares/old", true, false},
		{"tank/media", "/tank/shares/old/media", true, false},
		{"tank/media/private", "/tank/shares/old/media/private", false, true},
		{"tank/media/group", "/tank/shares/old/media/group", false, false},
		{"tank/media/system", "/tank/shares/old/media/system", false, false},
		{"tank/nas2", "/tank/shares/old/nas2", true, false},
	}
	if got := placements(listing, "tank", "/tank/shares/old", "tank/nas"); !reflect.DeepEqual(got, want) {
		t.Fatalf("placements %+v", got)
	}
}

func TestLockEvictsExistingDatasetsBeforeTheManagedOne(t *testing.T) {
	a, trace := fixture(t)
	t.Setenv("NAS_ZFS_EXISTING", `[{"Dataset":"tank/media","Target":"/tank/shares/media"}]`)
	t.Setenv("NAS_ZFS_TEST_CHILDREN", "yes\tavailable\ttank\ttank/media\nyes\tavailable\ttank/media/own\ttank/media/own\n"+
		"no\tavailable\ttank\ttank/media/idle\nyes\t-\t-\ttank/media/plain")
	if err := a.lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTrace(t, trace, []string{
		"zfs get -H -o value encryption tank/nas",
		"nas-secrets stop",
		"zfs list -H -r -t filesystem -o mounted,keystatus,encryptionroot,name tank/media",
		"zfs unmount tank/media/plain", "zfs unmount tank/media/own", "zfs unmount tank/media",
		"zfs unload-key tank", "zfs unload-key tank/media/own",
		"zfs get -H -o value mounted tank/nas",
		"zfs get -H -o value keystatus tank/nas",
	})
}

func TestExistingDatasetsAreConfinedToThePool(t *testing.T) {
	for raw, valid := range map[string]bool{
		"": true, `[{"Dataset":"tank","Target":"/tank/shares/all"}]`: true,
		`[{"Dataset":"other/media","Target":"/tank/shares/media"}]`: false,
		`[{"Dataset":"tank/nas","Target":"/tank/shares/media"}]`:    false,
		`[{"Dataset":"tank/nas/db","Target":"/tank/shares/media"}]`: false,
		`[{"Dataset":"tank/media","Target":"shares/media"}]`:        false,
		`{`: false,
	} {
		t.Setenv("NAS_ZFS_EXISTING", raw)
		if _, err := loadExisting("tank", "tank/nas"); (err == nil) != valid {
			t.Errorf("%s: %v", raw, err)
		}
	}
	t.Setenv("NAS_ZFS_EXISTING", `[{"Dataset":"other/media","Target":"/tank/shares/a"},{"Dataset":"tank/media","Target":"/tank/shares/b"}]`)
	if entries, err := loadExisting("tank", "tank/nas"); err == nil || len(entries) != 1 || entries[0].Dataset != "tank/media" {
		t.Errorf("a wrong entry takes the others away: %v %v", entries, err)
	}
}
