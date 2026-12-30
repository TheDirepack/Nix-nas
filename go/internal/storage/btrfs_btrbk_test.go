package storage

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// scheduled is a pool with two subvolumes below the NAS and a btrbk that takes the
// snapshots which its configuration names, at the time of now.
type scheduled struct {
	*progs
	mnt string
	now time.Time
	// runs has the configuration and the action of each run of btrbk.
	runs [][2]string
	// targetMount is the filesystem and the source of every local target.
	targetMount string
	fails       string
	btrfs
}

func newScheduled(t *testing.T) *scheduled {
	t.Helper()
	s := &scheduled{mnt: t.TempDir(), targetMount: "btrfs /dev/sdx1", now: time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)}
	if err := os.MkdirAll(filepath.Join(s.mnt, "apps/photos/db/pg"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.progs = newProgs(s.mnt, listFromNas)
	for _, child := range []string{"apps/photos", "apps/photos/db/pg"} {
		s.answers["btrfs subvolume show "+filepath.Join(s.mnt, child)] = Result{Stdout: "\tCreation time: \t\t2026-01-01 00:00:00 +0000\n"}
	}
	s.do = func(argv []string) (Result, error) {
		last := argv[len(argv)-1]
		switch {
		case strings.HasPrefix(strings.Join(argv, " "), "btrfs subvolume create"):
			return Result{}, os.Mkdir(last, 0o755)
		case argv[0] == "findmnt":
			return Result{Stdout: s.targetMount + "\n"}, nil
		case argv[0] == "btrbk":
			raw, err := os.ReadFile(argv[2])
			s.runs = append(s.runs, [2]string{string(raw), last})
			if s.fails == last {
				return Result{Code: 10, Stderr: "WARNING: target aborted"}, err
			}
			place := ""
			for line := range strings.Lines(string(raw)) {
				option, value, _ := strings.Cut(strings.TrimSpace(line), " ")
				if option == "snapshot_dir" {
					place = filepath.Join(s.mnt, value)
				} else if option == "snapshot_name" && last == "run" {
					err = os.MkdirAll(filepath.Join(place, value+"."+s.now.Format(btrbkTimeLayout)), 0o755)
				}
			}
			return Result{}, err
		}
		return Result{}, nil
	}
	s.btrfs = s.open(Programs{Now: func() time.Time { return s.now }})
	return s
}

func TestScheduleCoversEverySubvolume(t *testing.T) {
	s := newScheduled(t)
	if report, err := s.CheckSnapshots("tank/nas"); err != nil || len(report.Problems) != 3 {
		t.Fatalf("without snapshots: %+v, %v", report, err)
	}
	if err := s.TakeDueSnapshots("tank/nas"); err != nil {
		t.Fatal(err)
	}
	want := btrbkPolicy + "volume " + s.mnt + `
  subvolume .
    snapshot_dir .snapshots
    snapshot_name nas
  subvolume apps/photos
    snapshot_dir apps/photos/.snapshots
    snapshot_name nas@apps@photos
  subvolume apps/photos/db/pg
    snapshot_dir apps/photos/db/pg/.snapshots
    snapshot_name nas@apps@photos@db@pg
`
	if len(s.runs) != 1 || s.runs[0] != [2]string{want, "run"} {
		t.Fatalf("btrbk got %q", s.runs)
	}
	if report, err := s.CheckSnapshots("tank/nas"); err != nil || !report.OK() || !strings.Contains(report.Summary, "nas.20260615T120000+0000") {
		t.Fatalf("after the schedule: %+v, %v", report, err)
	}
	// Other snapshots are young, but not of the schedule.
	for _, other := range []string{"manual-2026-06-15T17-00-00Z", "nas.txt", "nasty.20260615T170000+0000"} {
		if err := os.Mkdir(filepath.Join(s.mnt, ".snapshots", other), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s.now = s.now.Add(5 * time.Hour)
	if report, err := s.CheckSnapshots("tank/nas"); err != nil || len(report.Problems) != 3 {
		t.Fatalf("old snapshots: %+v, %v", report, err)
	}
	if left, err := filepath.Glob(filepath.Join(os.TempDir(), "btrbk-*.conf")); err != nil || len(left) != 0 {
		t.Errorf("configurations stay behind: %q, %v", left, err)
	}
}

func TestANewSubvolumeMayHaveNoSnapshotYet(t *testing.T) {
	s := newScheduled(t)
	if err := s.TakeDueSnapshots("tank/nas"); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(s.mnt, "apps/photos/.snapshots")); err != nil {
		t.Fatal(err)
	}
	s.answers["btrfs subvolume show "+filepath.Join(s.mnt, "apps/photos")] = Result{Stdout: "\tCreation time: \t\t2026-06-15 11:30:00 +0000\n"}
	if report, err := s.CheckSnapshots("tank/nas"); err != nil || !report.OK() {
		t.Fatalf("a new subvolume: %+v, %v", report, err)
	}
}

func TestOneStrangeNameLeavesTheOthersTheirSnapshots(t *testing.T) {
	s := newScheduled(t)
	list := "ID 256 gen 10 top level 5 path nas\n"
	for i, name := range []string{"two words", "a/b", "a@b", "x\ttarget", "star*"} {
		list += "ID " + string(rune('3'+i)) + "00 gen 11 top level 256 path " + name + "\n"
		if err := os.MkdirAll(filepath.Join(s.mnt, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s.answers["btrfs subvolume list"] = Result{Stdout: list}
	err := s.TakeDueSnapshots("tank/nas")
	if err == nil || !strings.Contains(err.Error(), "two words") || !strings.Contains(err.Error(), "star*") {
		t.Fatalf("nobody hears of the names: %v", err)
	}
	if len(s.runs) != 1 || strings.Count(s.runs[0][0], "  subvolume ") != 2 {
		t.Fatalf("btrbk got %q", s.runs)
	}
}

func TestReplicateCopiesEverySubvolume(t *testing.T) {
	s, target := newScheduled(t), t.TempDir()
	if err := s.Replicate("tank/nas", target); err != nil {
		t.Fatal(err)
	}
	if len(s.runs) != 2 || s.runs[0][1] != "clean" || s.runs[1][1] != "run" || strings.Count(s.runs[1][0], "    target "+target+"\n") != 3 {
		t.Fatalf("btrbk got %q", s.runs)
	}
	for host, want := range map[string]string{"host": "root", "backup@host": "backup"} {
		s.runs = nil
		if err := s.Replicate("tank/nas", host+":/srv/replicas"); err != nil {
			t.Fatal(err)
		}
		config := s.runs[1][0]
		if !strings.Contains(config, "\nssh_user "+want+"\n") || strings.Count(config, "    target ssh://host/srv/replicas\n") != 3 {
			t.Errorf("btrbk got %q", config)
		}
	}
	for _, action := range []string{"clean", "run"} {
		s.fails = action
		if err := s.Replicate("tank/nas", target); err == nil || !strings.Contains(err.Error(), "target aborted") {
			t.Errorf("a failed %s: %v", action, err)
		}
	}
}

func TestReplicateRefusesATargetThatIsNoPlace(t *testing.T) {
	s := newScheduled(t)
	for _, bad := range []string{
		"", "-flag", "tank/replicas", s.mnt, filepath.Join(s.mnt, "sub"), "relative/path", "-host:/dir", "host:rel", ":/dir",
		"host:/a b", "host:/a;reboot", "host:/$(reboot)", "host:/`reboot`", "host:/a'b", "host:/a|b", "host:/a&b", "host:/a>b", "host:/a\nb",
		"host:/srv/../etc", "ho;st:/dir", "$(reboot):/dir", "a b:/dir", "/srv/../tank", "/srv/*", "host:/a,b",
	} {
		if err := s.Replicate("tank/nas", bad); err == nil {
			t.Errorf("Replicate accepted %q", bad)
		}
	}
	if len(s.runs) != 0 {
		t.Errorf("a refused target was used: %q", s.runs)
	}
}

func TestReplicateFindsThePoolBehindAnotherPath(t *testing.T) {
	s := newScheduled(t)
	elsewhere, link := t.TempDir(), filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(s.mnt, "apps"), link); err != nil {
		t.Fatal(err)
	}
	// Another mount can show the other disk of the same pool.
	for _, source := range []string{"btrfs /dev/vda[/replicas]", "btrfs /dev/vdb"} {
		s.targetMount = source
		for name, target := range map[string]string{"link": link, "other mount": elsewhere} {
			if err := s.Replicate("tank/nas", target); err == nil || !strings.Contains(err.Error(), "in the pool tank") {
				t.Errorf("%s on %s: %v", name, source, err)
			}
		}
	}
	// A link into the storage of the NAS is refused also when another disk is there.
	s.targetMount = "btrfs /dev/sdx1"
	if err := s.Replicate("tank/nas", link); err == nil || !strings.Contains(err.Error(), "inside the pool mount") {
		t.Errorf("a link into the storage: %v", err)
	}
	s.targetMount = "ext4 /dev/sda2"
	if err := s.Replicate("tank/nas", elsewhere); err == nil || !strings.Contains(err.Error(), "ext4") {
		t.Errorf("a disk that is not mounted: %v", err)
	}
	if err := s.Replicate("tank/nas", filepath.Join(elsewhere, "missing")); err == nil || !strings.Contains(err.Error(), "must exist") {
		t.Errorf("a missing directory: %v", err)
	}
	if len(s.runs) != 0 {
		t.Errorf("a refused target was used: %q", s.runs)
	}
	s.targetMount = "btrfs /dev/sdx1"
	good := filepath.Join(t.TempDir(), "good")
	if err := os.Symlink(elsewhere, good); err != nil {
		t.Fatal(err)
	}
	if err := s.Replicate("tank/nas", good); err != nil || !slices.ContainsFunc(s.runs, func(run [2]string) bool { return strings.Contains(run[0], "target "+elsewhere+"\n") }) {
		t.Errorf("a link to another disk: %v", err)
	}
}
