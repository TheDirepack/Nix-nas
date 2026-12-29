package nasdoctor

import (
	"compress/gzip"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

const mirrorStatus = `{"pools":{"tank":{"vdevs":{"tank":{"vdev_type":"root","vdevs":{"mirror-0":{"vdev_type":"mirror","vdevs":{
	"a":{"vdev_type":"disk","path":"/dev/a"},"b":{"vdev_type":"disk","path":"/dev/b"}}}}}}}}}`

func TestPoolRecordJoinsWhatTheAuthoritiesSay(t *testing.T) {
	const single = `{"pools":{"tank":{"vdevs":{"tank":{"vdevs":{"a":{"vdev_type":"disk","path":"/dev/a"}}}}}}}`
	for _, test := range []struct {
		name, status string
		zones        map[string]storageplanrule.Zones // a disk that is not here is gone
		redundancy   storageplanrule.Redundancy
		want         Status
		detail       string
	}{
		{"mirror", mirrorStatus, map[string]storageplanrule.Zones{"/dev/a": "conventional", "/dev/b": "conventional"}, "mirror", OK, ""},
		{"one disk", single, map[string]storageplanrule.Zones{"/dev/a": "conventional"}, "none", Info, ""},
		{"failed disk", mirrorStatus, map[string]storageplanrule.Zones{"/dev/a": "conventional"}, "mirror", OK, ""},
		{"zones nobody knows", mirrorStatus, map[string]storageplanrule.Zones{"/dev/a": "conventional", "/dev/b": "unknown"}, "mirror", Warning, "/dev/b: the kernel"},
		{"host-managed", mirrorStatus, map[string]storageplanrule.Zones{"/dev/a": "unknown", "/dev/b": "host-managed"}, "mirror", Critical, "/dev/b: it is a host-managed"},
		{"no list of disks", "{}", nil, "", Indeterminate, "no disks"},
	} {
		t.Run(test.name, func(t *testing.T) {
			d, _ := fixture(t)
			d.cfg.Pool, d.cfg.Dataset = "tank", "tank/nas"
			d.run = func(argv []string, _ time.Duration) (nascommon.CommandResult, error) {
				switch strings.Join(argv[:2], " ") {
				case "zpool status":
					return nascommon.CommandResult{Stdout: test.status}, nil
				case "zfs get":
					return nascommon.CommandResult{Stdout: "off\n"}, nil
				}
				return nascommon.CommandResult{}, nil
			}
			d.zones = func(path string) (storageplanrule.Zones, error) {
				if zones, there := test.zones[path]; there {
					return zones, nil
				}
				return storageplanrule.ZonesUnknown, fs.ErrNotExist
			}
			if record, checks := d.poolRecord(); record != nil || checks != nil {
				t.Fatalf("before setup: %+v, %+v", record, checks)
			}
			write(t, d.cfg.SetupState, "{}")
			record, checks := d.poolRecord()
			if len(checks) != 1 || checks[0].Status != test.want || !strings.Contains(text(checks[0].Detail), test.detail) {
				t.Errorf("%+v", checks)
			}
			can, _ := storageplanrule.CapabilitiesOf(storageplanrule.ZFS)
			want := PoolRecord{Name: "tank", Backend: "zfs", Capabilities: can, Encryption: "none", Redundancy: test.redundancy, Disks: record.Disks}
			if !reflect.DeepEqual(*record, want) || (test.redundancy != "") != (len(record.Disks) > 0) {
				t.Errorf("%+v", record)
			}
		})
	}
}

func TestAPoolThatIsNotImportedHasNoRecord(t *testing.T) {
	d, _ := fixture(t)
	d.cfg.Pool = "tank"
	write(t, d.cfg.SetupState, "{}")
	d.run = compiler("", 1, "no such pool")
	if record, checks := d.poolRecord(); record != nil || checks != nil {
		t.Errorf("%+v, %+v", record, checks)
	}
}

func TestRecordOfThePoolIsCompared(t *testing.T) {
	const same = `{"backend":"zfs","pool":"tank","volume":"tank/nas","encryption":"","groups":[{"role":"normal","layout":"mirror","disks":[{"id":"1"},{"id":"2"}]}]}`
	const guids = `{"pools":{"tank":{"vdevs":{"tank":{"vdevs":{"mirror-0":{"vdev_type":"mirror","vdevs":{
		"a":{"vdev_type":"disk","guid":1},"b":{"vdev_type":"disk","guid":2}}}}}}}}}`
	for name, test := range map[string]struct {
		record, status string
		present        int
		want           Status // empty for no check
	}{
		"same":                        {same, guids, 0, OK},
		"another disk":                {strings.Replace(same, `"2"`, `"3"`, 1), guids, 0, Warning},
		"no answer":                   {same, "", 0, Indeterminate},
		"no record":                   {"", guids, 0, Warning},
		"damaged record":              {"{", guids, 0, Warning},
		"the recorded pool is gone":   {same, guids, 1, ""},
		"the choice names a new pool": {strings.ReplaceAll(same, "tank", "vault"), guids, 1, Critical},
	} {
		t.Run(name, func(t *testing.T) {
			d, _ := fixture(t)
			d.cfg.Pool, d.cfg.Dataset = "tank", "tank/nas"
			d.run = func(argv []string, _ time.Duration) (nascommon.CommandResult, error) {
				switch strings.Join(argv[:2], " ") {
				case "zpool list":
					return nascommon.CommandResult{ReturnCode: test.present}, nil
				case "zpool status":
					return nascommon.CommandResult{Stdout: test.status}, nil
				}
				return nascommon.CommandResult{Stdout: "off\n"}, nil
			}
			if test.record != "" {
				write(t, d.cfg.StorageRecord, test.record)
			}
			if checks := d.recordChecks(); checks != nil {
				t.Fatalf("before setup: %+v", checks)
			}
			write(t, d.cfg.SetupState, "{}")
			switch checks := d.recordChecks(); {
			case test.want == "" && checks != nil, test.want != "" && (len(checks) != 1 || checks[0].Status != test.want):
				t.Errorf("%+v", checks)
			}
		})
	}
}

func TestBtrfsLUKSHeaderBackupCheck(t *testing.T) {
	d, _ := fixture(t)
	d.cfg.Pool = "tank"
	d.cfg.StorageBackend = storageplanrule.Btrfs
	d.cfg.HeaderBackupDir = t.TempDir()
	uuid := "11111111-2222-3333-4444-555555555555"
	rec := storage.Record{
		Backend:    storageplanrule.Btrfs,
		Pool:       "tank",
		Volume:     "tank/nas",
		Encryption: "aes-xts-plain64",
		Groups:     []storage.RecordedGroup{{Role: "normal", Layout: "raid1", Disks: []storage.RecordedDisk{{ID: "1", LUKSUUID: uuid}}}},
	}
	if got := d.luksHeaderCheck(rec); got.Status != Warning || !strings.Contains(text(got.Detail), "missing:") {
		t.Fatalf("missing backup: %+v", got)
	}
	path := storage.LUKSHeaderBackupPath(d.cfg.HeaderBackupDir, "tank", uuid)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	_, _ = gz.Write(append([]byte{'L', 'U', 'K', 'S', 0xba, 0xbe}, make([]byte, 32)...))
	_ = gz.Close()
	_ = f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := d.luksHeaderCheck(rec); got.Status != OK {
		t.Fatalf("valid backup: %+v", got)
	}
	if err := os.WriteFile(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := d.luksHeaderCheck(rec); got.Status != Warning || !strings.Contains(text(got.Detail), "invalid:") {
		t.Fatalf("corrupt backup: %+v", got)
	}
	rec.Groups[0].Disks[0].LUKSUUID = ""
	if got := d.luksHeaderCheck(rec); got.Status != Warning {
		t.Fatalf("empty UUIDs: %+v", got)
	}
}
