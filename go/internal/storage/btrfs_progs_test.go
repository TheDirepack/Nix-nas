package storage

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// The texts in this file are the output of btrfs-progs 7.3 on Linux 7.4 for a
// RAID1 of two disks.

const (
	// btrfs subvolume list /tank, where /tank has subvol=nas.
	listFromNas = `ID 256 gen 10 top level 5 path nas
ID 257 gen 10 top level 256 path .snapshots
ID 258 gen 11 top level 256 path apps/photos
ID 259 gen 11 top level 258 path apps/photos/.snapshots
ID 260 gen 10 top level 258 path apps/photos/db/pg
ID 261 gen 10 top level 257 path .snapshots/s1
ID 262 gen 11 top level 259 path apps/photos/.snapshots/s1
`
	// The same pool from a mount of subvol=nas/apps/photos.
	listFromPhotos = `ID 256 gen 10 top level 5 path nas
ID 257 gen 10 top level 256 path nas/.snapshots
ID 258 gen 11 top level 256 path nas/apps/photos
ID 259 gen 11 top level 258 path .snapshots
ID 260 gen 10 top level 258 path db/pg
ID 261 gen 10 top level 257 path nas/.snapshots/s1
ID 262 gen 11 top level 259 path .snapshots/s1
`
	// The same pool from a mount of subvolid=5.
	listFromTop = `ID 256 gen 10 top level 5 path nas
ID 257 gen 10 top level 256 path nas/.snapshots
ID 258 gen 11 top level 256 path nas/apps/photos
ID 259 gen 11 top level 258 path nas/apps/photos/.snapshots
ID 260 gen 10 top level 258 path nas/apps/photos/db/pg
ID 261 gen 10 top level 257 path nas/.snapshots/s1
ID 262 gen 11 top level 259 path nas/apps/photos/.snapshots/s1
`
	showTank = `Label: 'tank'  uuid: 33be8b7b-b4d8-4db7-a2d6-91002f4a7c88
	Total devices 2 FS bytes used 630030336
	devid    1 size 3221225472 used 1286799360 path /dev/vda
	devid    2 size 3221225472 used 1286799360 path /dev/vdb

`
	nasMount = " /dev/vda[/nas] rw,relatime,discard=async,space_cache=v2,subvolid=256,subvol=/nas\n"

	replaceNever     = "Never started\n"
	replaceRunning   = "8.6% done, 0 write errs, 0 uncorr. read errs\n"
	replaceSuspended = "Started on 30.Dec 01:18:20, suspended on 30.Dec 01:18:22 at 18.6%, 0 write errs, 0 uncorr. read errs\n"
	replaceCanceled  = "Started on 30.Dec 01:18:20, canceled on 30.Dec 01:18:23 at 0.0%, 0 write errs, 0 uncorr. read errs\n"
	replaceFinished  = "Started on 30.Dec 01:18:24, finished on 30.Dec 01:18:24, 0 write errs, 0 uncorr. read errs\n"

	balanceNone    = "No balance found on '/tank'\n"
	balanceRunning = "Balance on '/tank' is running\n2 out of about 8 chunks balanced (3 considered),  75% left\n"
	balancePaused  = "Balance on '/tank' is paused\n3 out of about 8 chunks balanced (3 considered),  62% left\n"

	scrubNever = "UUID:             33be8b7b-b4d8-4db7-a2d6-91002f4a7c88\n\tno stats available\n" +
		"Total to scrub:   544.00KiB\nRate:             0.00B/s\nError summary:    no errors found\n"
	scrubFirstSecond = "UUID:             bc0ce11d-3a89-4fe5-b16f-84d8617b5768\n\tno stats available\n" +
		"Time left:        0:00:00\nETA:              Wed Dec 30 01:18:25 2026\nTotal to scrub:   1.17GiB\n" +
		"Bytes scrubbed:   0.00B  (0.00%)\nRate:             0.00B/s (some device limits set)\nError summary:    no errors found\n"
	scrubIsRunning = "UUID:             33be8b7b-b4d8-4db7-a2d6-91002f4a7c88\nScrub started:    Wed Dec 30 01:16:35 2026\n" +
		"Status:           running\nDuration:         0:00:01\nTime left:        0:00:00\nETA:              Wed Dec 30 01:16:38 2026\n" +
		"Total to scrub:   2.93GiB\nBytes scrubbed:   2.93GiB  (100.00%)\nRate:             2.93GiB/s\nError summary:    no errors found\n"
	scrubFinished = "UUID:             33be8b7b-b4d8-4db7-a2d6-91002f4a7c88\nScrub started:    Wed Dec 30 01:16:35 2026\n" +
		"Status:           finished\nDuration:         0:00:01\nTotal to scrub:   2.93GiB\nRate:             2.93GiB/s\nError summary:    no errors found\n"
	scrubAborted = "UUID:             bc0ce11d-3a89-4fe5-b16f-84d8617b5768\nScrub started:    Wed Dec 30 01:18:24 2026\n" +
		"Status:           aborted\nDuration:         0:00:01\nTotal to scrub:   1.17GiB\nRate:             80.66MiB/s\nError summary:    no errors found\n"
	notBtrfs = "ERROR: not a btrfs filesystem: /tank\n"
)

// progs answers with the first text whose command starts the called one, and
// with silent success otherwise.
type progs struct {
	answers map[string]Result
	calls   []string
	// do runs before a command that has no answer.
	do func(argv []string) (Result, error)
}

func (p *progs) run(argv ...string) (Result, error) {
	line := strings.Join(argv, " ")
	p.calls = append(p.calls, line)
	best := ""
	for prefix := range p.answers {
		if strings.HasPrefix(line, prefix) && len(prefix) > len(best) {
			best = prefix
		}
	}
	if best != "" {
		return p.answers[best], nil
	}
	if p.do != nil {
		return p.do(argv)
	}
	return Result{}, nil
}

func newProgs(mountpoint, list string) *progs {
	return &progs{answers: map[string]Result{
		"btrfs filesystem show":              {Stdout: showTank},
		"findmnt -n -r -o TARGET":            {Stdout: mountpoint + nasMount},
		"btrfs subvolume list":               {Stdout: list},
		"btrfs replace status":               {Stdout: replaceNever},
		"btrfs balance status":               {Stdout: balanceNone},
		"btrfs scrub status":                 {Stdout: scrubFinished},
		"btrfs --format json filesystem df":  {Stdout: `{"filesystem-df":[{"bg-type":"Data","bg-profile":"RAID1","total":2268069888,"used":1572864000},{"bg-type":"System","bg-profile":"RAID1","total":41943040,"used":16384},{"bg-type":"Metadata","bg-profile":"RAID1","total":536870912,"used":1851392},{"bg-type":"GlobalReserve","bg-profile":"single","total":6029312,"used":0}]}`},
		"btrfs --format json device stats":   {Stdout: `{"device-stats":[{"device":"/dev/vda","devid":1,"write_io_errs":0,"read_io_errs":0,"flush_io_errs":0,"corruption_errs":0,"generation_errs":0},{"device":"/dev/vdb","devid":2,"write_io_errs":0,"read_io_errs":0,"flush_io_errs":0,"corruption_errs":0,"generation_errs":0}]}`},
		"btrfs filesystem usage":             {Stdout: "Overall:\n    Device size:\t\t        6442450944\n    Device slack:\t\t                 0\n    Used:\t\t\t        3149463552\n    Free (estimated):\t\t        1069547520\t(min: 1069547520)\n    Data ratio:\t\t\t              2.00\n"},
		"cryptsetup status":                  {Code: 4, Stderr: "not active"},
		"blkid":                              {Code: 2},
		"btrfs subvolume show " + mountpoint: {Stdout: "nas\n\tCreation time: \t\t2026-01-01 01:18:16 +0000\n"},
	}}
}

func (p *progs) open(programs Programs) btrfs {
	return btrfs{tools{storageplanrule.Btrfs, p.run}, programs}
}

func TestSubvolumesAreNamedFromTheTopOfThePool(t *testing.T) {
	want := []string{"nas", "nas/.snapshots", "nas/apps/photos", "nas/apps/photos/.snapshots", "nas/apps/photos/db/pg",
		"nas/.snapshots/s1", "nas/apps/photos/.snapshots/s1"}
	for name, mount := range map[string]struct{ list, id, path string }{
		"nas":    {listFromNas, "256", "nas"},
		"photos": {listFromPhotos, "258", "nas/apps/photos"},
		"top":    {listFromTop, "5", ""},
	} {
		got, err := parseSubvolumeList(mount.list, mount.id, mount.path)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	// "nas" is the mounted subvolume, and nas/nas is one in it.
	got, err := parseSubvolumeList("ID 256 gen 10 top level 5 path nas\nID 270 gen 10 top level 256 path nas\nID 271 gen 10 top level 5 path apps/photos\n", "256", "nas")
	if err != nil || !slices.Equal(got, []string{"nas", "nas/nas", "apps/photos"}) {
		t.Errorf("same names: %q, %v", got, err)
	}
	for _, bad := range []string{"apps/photos\n", "ID 256 gen 10 top level 5 path \n", "ID 256 path nas\n"} {
		if _, err := parseSubvolumeList(bad, "256", "nas"); !errors.Is(err, ErrAnswer) {
			t.Errorf("%q gave %v", bad, err)
		}
	}
	if _, err := parseSubvolumeList(listFromNas, "", "nas"); !errors.Is(err, ErrAnswer) {
		t.Errorf("a mount without subvolid gave %v", err)
	}
}

func TestChildSubvolumesAreFoundWithoutSnapshots(t *testing.T) {
	b := newProgs("/tank", listFromNas).open(Programs{})
	for volume, want := range map[string][]string{
		"tank/nas":                   {"tank/nas/apps/photos", "tank/nas/apps/photos/db/pg"},
		"tank/nas/apps/photos":       {"tank/nas/apps/photos/db/pg"},
		"tank/nas/apps/photos/db/pg": nil,
		"tank/nas/apps/photo":        nil,
	} {
		if got, err := b.Children(volume); err != nil || !slices.Equal(got, want) {
			t.Errorf("Children(%s) = %q, %v", volume, got, err)
		}
	}
	for volume, want := range map[string]bool{
		"tank/nas": true, "tank/nas/apps/photos": true, "tank/nas/apps/photos/db/pg": true,
		"tank/nas/apps": false, "tank/apps/photos": false, "tank": false,
	} {
		if got, err := b.VolumePresent(volume); err != nil || got != want {
			t.Errorf("VolumePresent(%s) = %v, %v", volume, got, err)
		}
	}
	if got, err := b.Mountpoint("tank/nas/apps/photos"); err != nil || got != "/tank/apps/photos" {
		t.Errorf("Mountpoint = %q, %v", got, err)
	}
}

func TestAMountOfAnotherFilesystemIsNotThePool(t *testing.T) {
	const other = "/mnt/usb /dev/sdx1[/nas] rw,relatime,subvolid=256,subvol=/nas\n"
	p := newProgs("/tank", listFromNas)
	p.answers["findmnt -n -r -o TARGET"] = Result{Stdout: other}
	p.answers["findmnt -n -r -o FSTYPE"] = Result{Stdout: "btrfs /dev/sdx1[/nas] rw,relatime,subvolid=256,subvol=/nas\n"}
	b := p.open(Programs{})
	if state, err := b.VolumeState("tank/nas"); err != nil || state.Mounted {
		t.Errorf("VolumeState = %+v, %v", state, err)
	}
	if got, err := b.Mountpoint("tank/nas"); err == nil {
		t.Errorf("Mountpoint = %q", got)
	}
	if err := b.CheckMount("tank/nas", Mounted{Mountpoint: "/tank"}); err == nil || !strings.Contains(err.Error(), "/dev/sdx1") {
		t.Errorf("CheckMount = %v", err)
	}
	p.answers["findmnt -n -r -o TARGET"] = Result{Stdout: other + "/tank" + nasMount}
	if got, err := b.Mountpoint("tank/nas"); err != nil || got != "/tank" {
		t.Errorf("Mountpoint beside the other = %q, %v", got, err)
	}
}

func TestBtrfsDeviceInPool(t *testing.T) {
	sysfs := t.TempDir()
	for uuid, fs := range map[string][2]string{"33be8b7b": {"tank", "vda"}, "bc0ce11d": {"usb", "sdx1"}} {
		if err := os.MkdirAll(filepath.Join(sysfs, uuid, "devices", fs[1]), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sysfs, uuid, "label"), []byte(fs[0]+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for source, want := range map[string]bool{
		"/dev/vda": true, "/dev/sdx1": false, "/dev/vdz": false,
		"/dev/mapper/nas-tank-33be8b7b-b4d8": true, "/dev/mapper/nas-tank2-33be8b7b": false, "/dev/mapper/vda": false,
	} {
		if got := BtrfsDeviceInPool(sysfs, source, "tank"); got != want {
			t.Errorf("BtrfsDeviceInPool(%s) = %v", source, got)
		}
	}
}

func TestRunningWorkIsFound(t *testing.T) {
	for name, test := range map[string]struct {
		replace, balance, scrub string
		task                    string
		percent                 int
		work                    string
	}{
		"idle":              {replaceNever, balanceNone, scrubNever, "", 0, ""},
		"replace":           {replaceRunning, balanceNone, scrubFinished, "resilver", 8, "copies its data"},
		"replace suspended": {replaceSuspended, balanceNone, scrubFinished, "", 0, ""},
		"replace canceled":  {replaceCanceled, balanceNone, scrubFinished, "", 0, ""},
		"replace finished":  {replaceFinished, balanceNone, scrubFinished, "", 0, ""},
		"balance":           {replaceNever, balanceRunning, scrubFinished, "expansion", 25, "rebalances"},
		"balance pausing": {replaceNever, strings.Replace(balanceRunning, "is running", "is running, pause requested", 1), scrubFinished,
			"expansion", 25, "rebalances"},
		"balance paused": {replaceFinished, balancePaused, scrubFinished, "", 0, ""},
		"scrub started":  {replaceNever, balanceNone, scrubFirstSecond, "", 0, "checks its data"},
		"scrub":          {replaceNever, balanceNone, scrubIsRunning, "", 0, "checks its data"},
		"scrub aborted":  {replaceNever, balanceNone, scrubAborted, "", 0, ""},
	} {
		p := newProgs("/tank", listFromNas)
		p.answers["btrfs replace status"] = Result{Stdout: test.replace}
		p.answers["btrfs balance status"] = Result{Stdout: test.balance}
		if test.balance != balanceNone {
			p.answers["btrfs balance status"] = Result{Code: 1, Stdout: test.balance}
		}
		p.answers["btrfs scrub status"] = Result{Stdout: test.scrub}
		b := p.open(Programs{})
		if work, err := b.Work(); err != nil || (work == "") != (test.work == "") || !strings.Contains(work, test.work) {
			t.Errorf("%s: Work = %q, %v", name, work, err)
		}
		if pools, err := b.PoolDisks(); err != nil || pools[0].Task != test.task || pools[0].Percent != test.percent {
			t.Errorf("%s: PoolDisks = %+v, %v", name, pools, err)
		}
	}
}

// power.Off must not take a question without an answer for an idle pool.
func TestAnUnansweredQuestionIsAnError(t *testing.T) {
	failure := Result{Code: 1, Stderr: notBtrfs}
	for _, command := range []string{"findmnt -n -r -o TARGET", "btrfs replace status", "btrfs balance status", "btrfs scrub status"} {
		p := newProgs("/tank", listFromNas)
		p.answers[command] = failure
		if work, err := p.open(Programs{}).Work(); err == nil {
			t.Errorf("Work without %q = %q", command, work)
		}
	}
	for _, command := range []string{"findmnt -n -r -o TARGET", "btrfs replace status", "btrfs balance status",
		"btrfs --format json device stats", "btrfs filesystem usage"} {
		p := newProgs("/tank", listFromNas)
		p.answers[command] = failure
		if pools, err := p.open(Programs{}).PoolDisks(); err == nil {
			t.Errorf("PoolDisks without %q = %+v", command, pools)
		}
	}
	for _, command := range []string{"findmnt -n -r -o TARGET", "btrfs --format json device stats", "btrfs filesystem usage"} {
		p := newProgs("/tank", listFromNas)
		p.answers[command] = failure
		if pools, err := p.open(Programs{}).Pools(); err == nil {
			t.Errorf("Pools without %q = %+v", command, pools)
		}
	}
	p := newProgs("/tank", listFromNas)
	p.answers["btrfs --format json filesystem df"], p.answers["btrfs filesystem df"] = failure, failure
	b := p.open(Programs{})
	if pools, err := b.PoolDisks(); err == nil {
		t.Errorf("PoolDisks without a profile = %+v", pools)
	}
	if record, err := b.structure("tank", "tank/nas"); err == nil {
		t.Errorf("structure without a profile = %+v", record)
	}
}

// A mounted pool that lost a disk lists it as a device without a path.
func TestAMissingDiskDegradesAWritablePool(t *testing.T) {
	p := newProgs("/tank", listFromNas)
	p.answers["btrfs filesystem show"] = Result{Stdout: "Label: 'tank'  uuid: 6cd5de0e-e06f-46c5-b23f-9b24653b2657\n" +
		"\tTotal devices 3 FS bytes used 163840\n\tdevid    1 size 3221225472 used 0 path /dev/vda\n" +
		"\tdevid    2 size 0 used 0 path  MISSING\n\tdevid    3 size 3221225472 used 759955456 path /dev/vdc\n\n"}
	b := p.open(Programs{})
	if pools, err := b.Pools(); err != nil || pools[0].Condition != Degraded {
		t.Errorf("Pools = %+v, %v", pools, err)
	}
	if pools, err := b.PoolDisks(); err != nil || pools[0].State != "DEGRADED" || pools[0].Groups[0].Members[1].State != "UNAVAIL" {
		t.Errorf("PoolDisks = %+v, %v", pools, err)
	}
}

func TestOnlyExitStatusTwoOfBlkidMeansNothingFound(t *testing.T) {
	p := newProgs("/tank", listFromNas)
	p.answers["btrfs filesystem show"] = Result{Code: 1, Stderr: "ERROR: not a valid btrfs filesystem: tank\n"}
	b := p.open(Programs{})
	if cipher, err := b.VolumeEncryption("tank/nas"); err != nil || cipher != "" {
		t.Errorf("nothing found: %q, %v", cipher, err)
	}
	p.answers["blkid"] = Result{Code: 4, Stderr: "usage error"}
	if cipher, err := b.VolumeEncryption("tank/nas"); err == nil {
		t.Errorf("a failed blkid reports the encryption %q", cipher)
	}
	if state, err := b.VolumeState("tank/nas"); err == nil {
		t.Errorf("a failed blkid reports the state %+v", state)
	}
}

func approvedDisk(t *testing.T, path string) setuprule.ApprovedDevices {
	t.Helper()
	id := setuprule.DeviceIdentity{Path: path, Size: "2097152"}
	approved, verdict := setuprule.Approve([]setuprule.DeviceIdentity{id}, []setuprule.DeviceIdentity{id}, []string{path}, true, false)
	if verdict != setuprule.Approved {
		t.Fatalf("Approve: %v", verdict)
	}
	return approved
}

func TestAFailedWidenMakesThePoolReadOnlyAgain(t *testing.T) {
	for _, command := range []string{"btrfs device add", "btrfs balance start"} {
		p := newProgs("/tank", listFromNas)
		p.answers["findmnt -n -r -o TARGET"] = Result{Stdout: "/tank" + strings.Replace(nasMount, " rw,", " ro,degraded,", 1)}
		p.answers[command] = Result{Code: 1, Stderr: "ERROR: no"}
		if err := p.open(Programs{}).Widen("tank", Group{Layout: "single"}, approvedDisk(t, "/dev/vdd")); err == nil {
			t.Fatalf("Widen succeeded without %q", command)
		}
		if last := p.calls[len(p.calls)-1]; last != "mount -o remount,ro /tank" {
			t.Errorf("%q failed, and the last command was %q", command, last)
		}
	}
}

// btrfs filesystem usage -b of a pool with a missing disk that held chunks of
// the profile single.
const usageOnlyCopyLost = `Overall:
    Device size:		        6442450944
    Device allocated:		        3179282432
    Device unallocated:		        3263168512
    Device missing:		        3221225472
    Device slack:		                 0
    Used:			        1891565568
    Free (estimated):		        4001366016	(min: 2369781760)
    Data ratio:			              1.00
    Metadata ratio:		              2.00

Data,single: Size:2625634304, Used:1887436800 (71.88%)
   /dev/vda	1317011456
   missing	1308622848

Metadata,RAID1: Size:268435456, Used:2048000 (0.76%)
   /dev/vda	 268435456
   missing	 268435456

Unallocated:
   /dev/vda	1627389952
   missing	1635778560
`

func TestAPoolThatStaysReadOnlyIsNotOfferedAReplacement(t *testing.T) {
	const replace, recover = "Replace the missing disk", "Copy the data that can still be read"
	disk := approvedDisk(t, "/dev/vdd")
	for name, test := range map[string]struct{ usage, notice string }{
		"only copy lost":      {usageOnlyCopyLost, recover},
		"copies left":         {strings.Replace(usageOnlyCopyLost, "Data,single", "Data,RAID1", 1), replace},
		"single on this disk": {strings.Replace(usageOnlyCopyLost, "   missing	1308622848\n", "", 1), replace},
	} {
		p := newProgs("/tank", listFromNas)
		p.answers["findmnt -n -r -o TARGET"] = Result{Stdout: "/tank" + strings.Replace(nasMount, " rw,", " ro,degraded,", 1)}
		p.answers["btrfs filesystem usage"] = Result{Stdout: test.usage}
		b := p.open(Programs{})
		if pools, err := b.PoolDisks(); err != nil || !strings.Contains(pools[0].Notice, test.notice) {
			t.Errorf("%s: %+v, %v", name, pools, err)
		}
		for change, err := range map[string]error{"Replace": b.Replace("tank", "2", disk), "Widen": b.Widen("tank", Group{Layout: "raid1"}, disk)} {
			if refused := err != nil && strings.Contains(err.Error(), recover); refused != (test.notice == recover) {
				t.Errorf("%s: %s = %v", name, change, err)
			}
		}
		if erased := slices.Contains(p.calls, "wipefs --all -- /dev/vdd"); erased == (test.notice == recover) {
			t.Errorf("%s: erased = %v", name, erased)
		}
	}
}

func TestReplaceReportsAnUnknownProfile(t *testing.T) {
	p := newProgs("/tank", listFromNas)
	failure := Result{Code: 1, Stderr: notBtrfs}
	p.answers["btrfs --format json filesystem df"], p.answers["btrfs filesystem df"] = failure, failure
	if err := p.open(Programs{}).Replace("tank", "2", approvedDisk(t, "/dev/vdd")); err == nil || !strings.Contains(err.Error(), "redundancy") {
		t.Errorf("Replace = %v", err)
	}
}

func TestDestroyVolumeTakesItsSnapshotsButNoOtherSubvolume(t *testing.T) {
	p := newProgs("/tank", listFromNas)
	b := p.open(Programs{})
	if err := b.DestroyVolume("tank/nas/apps/photos"); err == nil || !strings.Contains(err.Error(), "tank/nas/apps/photos/db/pg") {
		t.Fatalf("DestroyVolume with a child = %v", err)
	}
	deleted := func() []string {
		return slices.DeleteFunc(slices.Clone(p.calls), func(call string) bool { return !strings.HasPrefix(call, "btrfs subvolume delete") })
	}
	if got := deleted(); len(got) != 0 {
		t.Fatalf("the refused call deleted %q", got)
	}
	p.answers["btrfs subvolume list"] = Result{Stdout: strings.Replace(listFromNas, "ID 260 gen 10 top level 258 path apps/photos/db/pg\n", "", 1)}
	if err := b.DestroyVolume("tank/nas/apps/photos"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"btrfs subvolume delete /tank/apps/photos/.snapshots/s1",
		"btrfs subvolume delete /tank/apps/photos/.snapshots",
		"btrfs subvolume delete /tank/apps/photos",
	}
	if got := deleted(); !slices.Equal(got, want) {
		t.Fatalf("deleted %q", got)
	}
}

func TestSnapshotsDoNotFollowALinkOfAnApplication(t *testing.T) {
	volume, elsewhere := t.TempDir(), t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(volume, ".snapshots")); err != nil {
		t.Fatal(err)
	}
	p := newProgs(volume, listFromNas)
	if err := p.open(Programs{}).CreateSnapshot("tank/nas", "s1"); err == nil {
		t.Fatalf("a snapshot was made behind a link: %q", p.calls)
	}
}

func TestCheckSnapshotsCoversEverySubvolume(t *testing.T) {
	mnt := t.TempDir()
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	p := newProgs(mnt, listFromNas)
	made := []string{}
	p.do = func(argv []string) (Result, error) {
		if argv[2] == "create" || argv[2] == "snapshot" {
			made = append(made, argv[len(argv)-1])
			return Result{}, os.MkdirAll(argv[len(argv)-1], 0o755)
		}
		return Result{}, nil
	}
	created := map[string]string{"apps/photos": "2026-01-01 00:00:00 +0000", "apps/photos/db/pg": "2026-01-01 00:00:00 +0000"}
	for child, at := range created {
		p.answers["btrfs subvolume show "+filepath.Join(mnt, child)] = Result{Stdout: child + "\n\tCreation time: \t\t" + at + "\n"}
	}
	if err := os.MkdirAll(filepath.Join(mnt, "apps/photos/db/pg"), 0o755); err != nil {
		t.Fatal(err)
	}
	b := p.open(Programs{Now: func() time.Time { return now }})
	if err := b.takeDueForVolume("tank/nas", now); err != nil {
		t.Fatal(err)
	}
	if report, err := b.CheckSnapshots("tank/nas"); err != nil || len(report.Problems) != 2*len(btrfsCadences) {
		t.Fatalf("subvolumes without snapshots: %+v, %v", report, err)
	}
	// The schedule may not have reached a new subvolume.
	for child := range created {
		p.answers["btrfs subvolume show "+filepath.Join(mnt, child)] = Result{Stdout: "\tCreation time: \t\t2026-06-15 11:30:00 +0000\n"}
	}
	if report, err := b.CheckSnapshots("tank/nas"); err != nil || !report.OK() {
		t.Fatalf("new subvolumes: %+v, %v", report, err)
	}
	made = nil
	if err := b.TakeDueSnapshots("tank/nas"); err != nil {
		t.Fatal(err)
	}
	// The directory for the snapshots and one for each cadence, in both.
	if len(made) != 2*(1+len(btrfsCadences)) {
		t.Fatalf("made %q", made)
	}
	if report, err := b.CheckSnapshots("tank/nas"); err != nil || !report.OK() || !strings.Contains(report.Summary, "2 subvolume(s)") {
		t.Fatalf("after the schedule: %+v, %v", report, err)
	}
	now = now.Add(5 * time.Hour)
	if report, err := b.CheckSnapshots("tank/nas"); err != nil || len(report.Problems) != 3 {
		t.Fatalf("old snapshots: %+v, %v", report, err)
	}
}
