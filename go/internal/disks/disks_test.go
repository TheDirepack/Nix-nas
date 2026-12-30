package disks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

const gigabyte = 1_000_000_000

// machine has the disks a to f, each with the serial number of its letter. a and
// b are the mirror of the pool.
type machine struct {
	*Manager
	t      *testing.T
	calls  []string
	status string
	broken []string // starts of commands that fail
	smart  []string // answers about the self-test
	active bool     // a test unit runs
	busy   map[string]bool
}

func newMachine(t *testing.T) *machine {
	m := &machine{t: t, busy: map[string]bool{}, status: pool("", disk("a", "ONLINE")+","+disk("b", "ONLINE"))}
	sysfs := t.TempDir()
	numbers := map[string]string{}
	for i, name := range []string{"a", "b", "c", "d", "e", "f"} {
		number := fmt.Sprintf("8:%d", i*16)
		numbers["/dev/disk/by-id/"+name] = number
		dir := filepath.Join(sysfs, number)
		size := map[string]int{"e": 200, "f": 50}[name]
		if size == 0 {
			size = 100
		}
		for file, content := range map[string]string{"size": fmt.Sprint(size * gigabyte / 512), "diskseq": fmt.Sprint(i), "queue/zoned": "none"} {
			if err := errors.Join(os.MkdirAll(filepath.Join(dir, "queue"), 0o755), os.WriteFile(filepath.Join(dir, file), []byte(content+"\n"), 0o600)); err != nil {
				t.Fatal(err)
			}
		}
	}
	m.Manager = &Manager{
		sysfs: sysfs, records: t.TempDir(), run: m.answer, backend: storage.Open(storageplanrule.ZFS, m.answer), name: storageplanrule.ZFS,
		number: func(path string) (string, error) {
			if number, found := numbers[path]; found {
				return number, nil
			}
			return "", os.ErrNotExist
		},
		free: func(path string) error {
			if m.busy[path] {
				return errors.New("busy")
			}
			return nil
		},
		verify: func(disks []setuprule.DeviceIdentity) error {
			m.calls = append(m.calls, fmt.Sprint("verify ", len(disks)))
			return nil
		},
		lock: func(_ string, fn func() error) error { return fn() },
	}
	return m
}

func disk(name, state string) string {
	return fmt.Sprintf(`"%s":{"name":"%s","vdev_type":"disk","guid":1844674407370955161%d,"path":"/dev/disk/by-id/%s","state":"%s","rep_dev_size":%d,"read_errors":0}`,
		name, name, name[0]-'a', name, state, 99*gigabyte)
}

func pool(extra, members string) string {
	return `{"pools":{"tank":{"name":"tank","state":"ONLINE"` + extra + `,"vdevs":{"tank":{"vdev_type":"root","vdevs":{
		"mirror-0":{"name":"mirror-0","vdev_type":"mirror","state":"ONLINE","vdevs":{` + members + `}}}}}}}}`
}

func (m *machine) answer(argv ...string) (storage.Result, error) {
	line := strings.Join(argv, " ")
	if slices.ContainsFunc(m.broken, func(start string) bool { return strings.HasPrefix(line, start) }) {
		return storage.Result{Code: 1, Stderr: "broken"}, nil
	}
	switch {
	case argv[0] == "lsblk":
		var rows []string
		for i, name := range []string{"a", "b", "c", "d", "e", "f"} {
			size := 100
			if name == "e" {
				size = 200
			}
			rows = append(rows, fmt.Sprintf(`{"path":"/dev/sd%s","id-link":"%s","maj:min":"8:%d","type":"disk","mountpoints":[null],"size":%d,"serial":"SN-%s","children":[
				{"path":"/dev/sd%s1","maj:min":"8:%d","type":"part","mountpoints":[null],"fstype":"ntfs","label":"old"}]}`, name, name, i*16, size*gigabyte, name, name, i*16+1))
		}
		return storage.Result{Stdout: `{"blockdevices":[` + strings.Join(rows, ",") + `,
			{"path":"/dev/sdx","maj:min":"8:200","type":"disk","mountpoints":[null],"size":5}]}`}, nil
	case argv[0] == "cat":
		return storage.Result{Stdout: "Filename Type Size Used Priority\n"}, nil
	case strings.HasPrefix(line, "zpool status"):
		return storage.Result{Stdout: m.status}, nil
	case strings.HasPrefix(line, "smartctl --json --health"):
		return storage.Result{Code: 8, Stdout: fmt.Sprintf(`{"smart_status":{"passed":%v}}`, !strings.HasSuffix(line, "d"))}, nil
	case strings.HasPrefix(line, "smartctl --json --capabilities"):
		next := m.smart[0]
		m.smart = m.smart[1:]
		return storage.Result{Stdout: next}, nil
	case strings.HasPrefix(line, "systemctl is-active"):
		return storage.Result{Stdout: map[bool]string{true: "activating\n", false: "inactive\n"}[m.active]}, nil
	}
	m.calls = append(m.calls, line)
	return storage.Result{}, nil
}

func (m *machine) review(request Request) Plan {
	m.t.Helper()
	plan, err := m.Review(request)
	if err != nil {
		m.t.Fatal(err)
	}
	return plan
}

func byID(names ...string) []string {
	var paths []string
	for _, name := range names {
		paths = append(paths, "/dev/disk/by-id/"+name)
	}
	return paths
}

func TestOverviewSeparatesUsedAndUnusedDisks(t *testing.T) {
	m := newMachine(t)
	m.busy["/dev/sdc"] = true
	m.rest = filepath.Join(t.TempDir(), "disks.json")
	if err := os.WriteFile(m.rest, []byte(`{"sdb":{"asleep":true,"changed":5,"wakes":2}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m.status = pool(`,"scan_stats":{"function":"RESILVER","state":"SCANNING","to_examine":200,"issued":50}`, disk("a", "ONLINE")+","+disk("gone", "UNAVAIL"))
	got, err := m.Overview()
	if err != nil {
		t.Fatal(err)
	}
	group := got.Pools[0].Groups[0]
	if got.Pools[0].Task != "resilver" || got.Pools[0].Percent != 25 || group.Losses != 0 || group.Members[0].Disk.Serial != "SN-a" || group.Members[1].Disk != nil {
		t.Errorf("%+v", got.Pools)
	}
	refusals := map[string]bool{}
	for _, disk := range got.Unused {
		refusals[disk.Name()] = disk.Refusal != ""
	}
	if len(refusals) != 6 || refusals["SN-b"] || !refusals["SN-c"] || refusals["SN-d"] || !refusals["sdx"] || got.Unused[2].Health != "failing" || got.Unused[0].Sleep == nil || !got.Unused[0].Sleep.Asleep || got.Unused[1].Sleep != nil {
		t.Errorf("%v", got.Unused)
	}
	raw, err := json.Marshal(got)
	if err != nil || !strings.Contains(string(raw), `"id":"18446744073709551610"`) || !strings.Contains(string(raw), `"disk":{"path"`) {
		t.Errorf("%s, %v", raw, err)
	}
}

func TestChanges(t *testing.T) {
	const second = "18446744073709551611"
	for name, test := range map[string]struct {
		request Request
		want    string
	}{
		"replace": {Request{Action: "replace", Pool: "tank", Member: second, Disks: byID("c")}, "zpool replace tank " + second + " /dev/disk/by-id/c"},
		"widen":   {Request{Action: "widen", Pool: "tank", Group: "mirror-0", Disks: byID("c")}, "zpool attach tank 18446744073709551610 /dev/disk/by-id/c"},
		"add":     {Request{Action: "add", Pool: "tank", Layout: "mirror", Disks: byID("c", "d")}, "zpool add tank mirror /dev/disk/by-id/c /dev/disk/by-id/d"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			plan := m.review(test.request)
			if len(plan.Facts) == 0 || len(plan.Erases) != len(test.request.Disks) || plan.Erases[0].Contents[0] != "ntfs (old)" || len(m.calls) != 0 {
				t.Fatalf("%+v, %q", plan, m.calls)
			}
			test.request.Reviewed = plan.Reviewed
			for _, confirmed := range [][]string{nil, {"SN-c", "SN-x"}, {"SN-b"}, {""}} {
				test.request.Confirmed = confirmed
				if name != "add" && len(confirmed) == 2 {
					continue
				}
				if err := m.Change(test.request); err == nil || len(m.calls) != 0 {
					t.Fatalf("confirmed %q: %v, %q", confirmed, err, m.calls)
				}
			}
			test.request.Confirmed = []string{"SN-c", " SN-d "}[:len(plan.Erases)]
			changed := test.request
			changed.Reviewed = slices.Clone(plan.Reviewed)
			changed.Reviewed[0].DiskSeq = "9"
			if err := m.Change(changed); err == nil || len(m.calls) != 0 {
				t.Fatalf("%v, %q", err, m.calls)
			}
			if err := m.Change(test.request); err != nil {
				t.Fatal(err)
			}
			check := fmt.Sprint("verify ", len(plan.Erases))
			want := []string{check, "wipefs --all -- " + strings.Join(test.request.Disks, " "), check, test.want}
			if !slices.Equal(m.calls, want) {
				t.Errorf("%q", m.calls)
			}
			m.broken = []string{"zpool replace", "zpool attach", "zpool add"}
			if err := m.Change(test.request); !errors.Is(err, ErrStarted) {
				t.Error(err)
			}
		})
	}
}

func TestReviewRefuses(t *testing.T) {
	replace := Request{Action: "replace", Pool: "tank", Member: "18446744073709551611", Disks: byID("c")}
	for name, change := range map[string]func(*machine, *Request){
		"a disk of the pool":    func(_ *machine, r *Request) { r.Disks = byID("a") },
		"a disk in use":         func(m *machine, _ *Request) { m.busy["/dev/sdc"] = true },
		"a disk without a name": func(_ *machine, r *Request) { r.Disks = []string{"/dev/sdx"} },
		"a missing disk":        func(_ *machine, r *Request) { r.Disks = byID("z") },
		"a smaller disk":        func(_ *machine, r *Request) { r.Disks = byID("f") },
		"no disk":               func(_ *machine, r *Request) { r.Disks = nil },
		"another pool":          func(_ *machine, r *Request) { r.Pool = "other" },
		"an old member":         func(_ *machine, r *Request) { r.Member = "1" },
		"another action":        func(_ *machine, r *Request) { r.Action = "remove" },
		"a weaker group":        func(_ *machine, r *Request) { r.Action, r.Layout = "add", "single" },
		"disks of other sizes":  func(_ *machine, r *Request) { r.Action, r.Layout, r.Disks = "add", "mirror", byID("c", "e") },
		"nothing to grow":       func(_ *machine, r *Request) { r.Action, r.Group, r.Disks = "grow", "mirror-0", nil },
		"a pool that is working": func(m *machine, _ *Request) {
			m.status = pool(`,"raidz_expand_stats":{"state":"SCANNING"}`, disk("a", "ONLINE")+","+disk("b", "ONLINE"))
		},
		"an unknown layout": func(m *machine, _ *Request) {
			m.status = strings.Replace(m.status, `"vdev_type":"mirror"`, `"vdev_type":"draid"`, 1)
		},
		"a disk under test": func(m *machine, _ *Request) {
			m.active = true
			if err := os.WriteFile(m.recordPath("c"), []byte(`{"state":"running"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, request := newMachine(t), replace
			change(m, &request)
			if plan, err := m.Review(request); err == nil {
				t.Errorf("%+v", plan)
			}
		})
	}
}

func TestGrow(t *testing.T) {
	m := newMachine(t)
	m.status = strings.Replace(m.status, `"vdev_type":"mirror"`, `"vdev_type":"mirror","ex_dev_size":1000`, 1)
	if err := m.Change(Request{Action: "grow", Pool: "tank", Group: "mirror-0"}); err != nil || len(m.calls) != 2 || m.calls[0] != "zpool online -e tank 18446744073709551610" {
		t.Errorf("%q, %v", m.calls, err)
	}
}

func TestStartAndStopATest(t *testing.T) {
	m := newMachine(t)
	request := Request{Action: "test", Disks: byID("c"), Confirmed: []string{"SN-c"}}
	request.Reviewed = m.review(request).Reviewed
	if err := errors.Join(m.Change(request), m.StopTest("/dev/disk/by-id/c")); err != nil {
		t.Fatal(err)
	}
	want := []string{"verify 1", "systemctl start --no-block nas-disk-test@c.service", "systemctl stop --no-block nas-disk-test@c.service"}
	if !slices.Equal(m.calls, want) {
		t.Errorf("%q", m.calls)
	}
}

func TestTheTestOfADisk(t *testing.T) {
	const (
		half   = `{"ata_smart_data":{"self_test":{"status":{"remaining_percent":50}}}}`
		ended  = `{"ata_smart_data":{"self_test":{"status":{"passed":true}}}}`
		failed = `{"ata_smart_data":{"self_test":{"status":{"passed":false,"string":"read failure"}}}}`
		nvme   = `{"nvme_self_test_log":{"current_self_test_operation":{"value":2},"current_self_test_completion_percent":7}}`
		sas    = `{"scsi_self_test_0":{"result":{"value":15,"string":"Self test in progress ..."}}}`
		sasOK  = `{"scsi_self_test_0":{"result":{"value":0,"string":"Completed"}}}`
		silent = `{"smartctl":{}}`
		broken = `{"nvme_self_test_log":{"current_self_test_operation":{"value":0},"table":[{"self_test_result":{"value":6,"string":"failed segment"}}]}}`
	)
	for name, test := range map[string]struct {
		disk, broken string
		smart        []string
		bad          string
		scan         error
		state, note  string
	}{
		"passes":              {disk: "c", smart: []string{half, ended}, state: Passed},
		"NVMe":                {disk: "c", smart: []string{nvme, broken}, state: Failed, note: "failed segment"},
		"SAS":                 {disk: "c", smart: []string{sas, sasOK}, state: Passed},
		"says no result":      {disk: "c", smart: []string{silent}, state: Passed, note: "does not say"},
		"without a self-test": {disk: "c", broken: "smartctl --json --test", state: Passed, note: "no self-test"},
		"fails its self-test": {disk: "c", smart: []string{failed}, state: Failed, note: "read failure"},
		"bad blocks":          {disk: "c", smart: []string{ended}, bad: "17\n18\n", state: Failed, note: "at least 2 bad places"},
		"scan ends":           {disk: "c", smart: []string{ended}, scan: errors.New("I/O error"), state: Failed, note: "ended early"},
		"about to fail":       {disk: "d", smart: []string{ended}, state: Failed, note: "about to fail"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.smart = test.smart
			if test.broken != "" {
				m.broken = []string{test.broken}
			}
			scanned := &tester{Manager: m.Manager, disk: "/dev/disk/by-id/" + test.disk}
			scanned.scan = func(_ context.Context, progress io.Writer, argv ...string) (string, error) {
				if line := strings.Join(argv, " "); line != "badblocks -w -s -e 100 -t random -b 4096 -c 1024 /dev/disk/by-id/"+test.disk {
					t.Error(line)
				}
				for _, part := range []string{"Testing with random pattern:   0.00% done, 0:00 elapsed. (0/0/0 errors)\b\b\b 12.", "50% done, 0:01 elapsed."} {
					if _, err := io.WriteString(progress, part); err != nil {
						t.Error(err)
					}
				}
				if scanned.record.Percent != 12 || scanned.record.Step != "Writing" {
					t.Errorf("%+v", scanned.record)
				}
				return test.bad, test.scan
			}
			err := scanned.test(t.Context())
			got := m.Manager.record("/dev/disk/by-id/" + test.disk)
			if got == nil || got.State != test.state || (err != nil) != (test.state == Failed) || !strings.Contains(strings.Join(got.Notes, " "), test.note) || (test.note == "") != (len(got.Notes) == 0) || len(m.smart) != 0 {
				t.Errorf("%+v, %v", got, err)
			}
		})
	}
	t.Run("stopped", func(t *testing.T) {
		m := newMachine(t)
		ctx, stop := context.WithCancel(t.Context())
		stop()
		scanned := &tester{Manager: m.Manager, disk: "/dev/disk/by-id/c", poll: 1 << 40}
		if err := scanned.test(ctx); err != nil {
			t.Fatal(err)
		}
		if got := m.Manager.record("c"); got.State != Stopped || !slices.Contains(m.calls, "smartctl --abort /dev/disk/by-id/c") {
			t.Errorf("%+v %q", got, m.calls)
		}
	})
	t.Run("a disk in use", func(t *testing.T) {
		m := newMachine(t)
		if err := (&tester{Manager: m.Manager, disk: "/dev/disk/by-id/a"}).test(t.Context()); err == nil || len(m.calls) != 0 {
			t.Errorf("%v, %q", err, m.calls)
		}
	})
}

func TestBlockSizeStaysBelowTheLimitOfBadblocks(t *testing.T) {
	if small, large := blockSize(1000), blockSize(24_000*gigabyte/512); small != 4096 || large != 8192 {
		t.Error(small, large)
	}
}

func TestOverviewReportsCapabilitiesAndRefusesUnsupportedOperations(t *testing.T) {
	m := newMachine(t)
	overview, err := m.Overview()
	if err != nil {
		t.Fatal(err)
	}
	if overview.Backend != storageplanrule.ZFS || !overview.Capabilities.ReplaceDisk || !overview.Capabilities.WidenGroup || !overview.Capabilities.AddGroup || !overview.Capabilities.GrowGroup {
		t.Fatalf("unexpected overview capabilities: %+v", overview)
	}
	m.name = storageplanrule.Backend("xfs")
	for _, req := range []Request{
		{Action: "add", Pool: "tank", Layout: "mirror", Disks: []string{"/dev/disk/by-id/c", "/dev/disk/by-id/d"}},
		{Action: "grow", Pool: "tank", Group: "mirror-0"},
		{Action: "replace", Pool: "tank", Member: "/dev/disk/by-id/a", Disks: []string{"/dev/disk/by-id/c"}},
		{Action: "widen", Pool: "tank", Group: "mirror-0", Disks: []string{"/dev/disk/by-id/c"}},
	} {
		if _, err := m.Review(req); err == nil || !strings.Contains(err.Error(), "cannot") {
			t.Errorf("%s on unsupported backend: %v", req.Action, err)
		}
	}
}

func TestBtrfsDiskOverviewReviewAndWiden(t *testing.T) {
	m := newMachine(t)
	m.name = storageplanrule.Btrfs
	showOut := "Label: 'tank'  uuid: aaaa\n\tTotal devices 2 FS bytes used 100\n" +
		"\tdevid 1 size 100000000000 used 1000 path /dev/disk/by-id/a\n" +
		"\tdevid 2 size 100000000000 used 1000 path /dev/disk/by-id/b\n"
	dfOut := `{"filesystem-df":[{"bg-type":"Data","bg-profile":"RAID1","total":1000,"used":100},{"bg-type":"Metadata","bg-profile":"RAID1","total":100,"used":10}]}`
	btrfsRun := func(argv ...string) (storage.Result, error) {
		line := strings.Join(argv, " ")
		switch {
		case strings.HasPrefix(line, "btrfs filesystem show"):
			return storage.Result{Stdout: showOut}, nil
		case strings.HasPrefix(line, "findmnt"):
			return storage.Result{Stdout: "/tank /dev/disk/by-id/a rw,subvolid=256,subvol=/nas\n"}, nil
		case strings.HasPrefix(line, "btrfs --format json filesystem df"):
			return storage.Result{Stdout: dfOut}, nil
		case strings.HasPrefix(line, "btrfs --format json device stats"):
			return storage.Result{Stdout: `{"device-stats":[]}`}, nil
		case strings.HasPrefix(line, "btrfs filesystem usage"):
			return storage.Result{Stdout: "Overall:\n    Device slack:\t 0\n"}, nil
		case strings.HasPrefix(line, "btrfs replace status"):
			return storage.Result{Stdout: "Never started\n"}, nil
		case strings.HasPrefix(line, "btrfs balance status"):
			return storage.Result{Stdout: "No balance found on '/tank'\n"}, nil
		case strings.HasPrefix(line, "cryptsetup status"):
			return storage.Result{Code: 4}, nil
		}
		return m.answer(argv...)
	}
	m.backend = storage.Open(storageplanrule.Btrfs, btrfsRun)

	ov, err := m.Overview()
	if err != nil {
		t.Fatalf("Overview: %v", err)
	}
	if ov.Backend != storageplanrule.Btrfs || !ov.Capabilities.ReplaceDisk || !ov.Capabilities.WidenGroup || ov.Capabilities.AddGroup || !ov.Capabilities.GrowGroup {
		t.Fatalf("unexpected Btrfs capabilities: %+v", ov)
	}
	// Adding a separate group is refused for Btrfs.
	if _, err := m.Review(Request{Action: "add", Pool: "tank", Layout: "raid1", Disks: byID("c", "d")}); err == nil {
		t.Fatal("expected add refusal on Btrfs")
	}
	// Widening a RAID1 Btrfs pool reports more space across all disks.
	plan, err := m.Review(Request{Action: "widen", Pool: "tank", Group: "tank", Disks: byID("e")})
	if err != nil {
		t.Fatalf("Review widen: %v", err)
	}
	if !slices.Contains(plan.Facts, "The pool gets more space across all disks.") {
		t.Fatalf("unexpected Btrfs widen facts: %q", plan.Facts)
	}
	// Widening a single-disk Btrfs pool explains RAID1 copy conversion.
	showOut = "Label: 'tank'  uuid: aaaa\n\tTotal devices 1 FS bytes used 100\n\tdevid 1 size 100000000000 used 1000 path /dev/disk/by-id/a\n"
	dfOut = `{"filesystem-df":[{"bg-type":"Data","bg-profile":"single","total":1000,"used":100},{"bg-type":"Metadata","bg-profile":"DUP","total":100,"used":10}]}`
	planSingle, err := m.Review(Request{Action: "widen", Pool: "tank", Group: "tank", Disks: byID("c")})
	if err != nil {
		t.Fatalf("Review single widen: %v", err)
	}
	if !slices.Contains(planSingle.Facts, "The new disk gets a copy of all data of the pool (RAID1). The space stays the same.") {
		t.Fatalf("unexpected Btrfs single widen facts: %q", planSingle.Facts)
	}
}

func TestSizesAreWrittenAsThePagesWriteThem(t *testing.T) {
	for sectors, want := range map[int]string{7814037168: "4 TB", 976773168: "500.1 GB", 2930277168: "1.5 TB"} {
		if got := bytes(sectors); got != want {
			t.Errorf("%d sectors: %s, want %s", sectors, got, want)
		}
	}
}
