package nasdoctor

import (
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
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
