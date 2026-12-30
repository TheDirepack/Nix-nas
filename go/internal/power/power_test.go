package power

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
)

const (
	quiet    = `{"device":{"protocol":"ATA"},"ata_smart_data":{"self_test":{"status":{"value":0}}}}`
	selfTest = `{"device":{"protocol":"ATA"},"ata_smart_data":{"self_test":{"status":{"value":249}}}}`
)

type bench struct {
	*Sleeper
	t       *testing.T
	now     time.Time
	answers map[string]storage.Result
	stopped []string
	asked   int
}

func newBench(t *testing.T) *bench {
	b := &bench{t: t, now: time.Unix(1_800_000_000, 0), answers: map[string]storage.Result{}}
	b.Sleeper = NewSleeper(30*time.Minute, func(argv ...string) (storage.Result, error) {
		name := filepath.Base(argv[len(argv)-1])
		if argv[1] == "--json" {
			b.asked++
			return b.answers[name], nil
		}
		if argv[1] != "--set=standby,now" {
			t.Fatalf("unexpected command %q", argv)
		}
		b.stopped = append(b.stopped, name)
		return b.answers["stop "+name], nil
	})
	b.blocks, b.status = t.TempDir(), filepath.Join(t.TempDir(), "disks.json")
	return b
}

func (b *bench) set(name, rotational string, sequence, sectors int) {
	b.t.Helper()
	dir := filepath.Join(b.blocks, name)
	for file, content := range map[string]string{
		"queue/rotational": rotational, "diskseq": fmt.Sprint(sequence),
		"stat": fmt.Sprintf("1 0 %d 5 1 0 8 5 0 5 5", sectors),
	} {
		if err := errors.Join(os.MkdirAll(filepath.Join(dir, "queue"), 0o750), os.WriteFile(filepath.Join(dir, file), []byte(content+"\n"), 0o600)); err != nil {
			b.t.Fatal(err)
		}
	}
	if b.answers[name].Stdout == "" {
		b.answers[name] = storage.Result{Stdout: quiet}
	}
}

func (b *bench) pass(minutes int) {
	b.t.Helper()
	b.now = b.now.Add(time.Duration(minutes) * time.Minute)
	if err := b.Round(b.now); err != nil {
		b.t.Fatal(err)
	}
}

func TestQuietDisksSleepAndWakeUp(t *testing.T) {
	b := newBench(t)
	b.set("sda", "1", 1, 100)
	b.set("sdb", "1", 2, 100)
	b.set("sdc", "0", 3, 100) // no hard disk
	b.set("nvme0n1", "1", 4, 100)
	b.pass(0)
	b.pass(20)
	b.set("sdb", "1", 2, 101)
	b.pass(9)
	b.pass(1)
	if !slices.Equal(b.stopped, []string{"sda"}) {
		t.Fatal(b.stopped)
	}
	b.pass(60)
	if !slices.Equal(b.stopped, []string{"sda", "sdb"}) {
		t.Fatal(b.stopped)
	}
	b.set("sda", "1", 1, 200)
	b.pass(1)
	got := ReadStatus(b.status)
	if len(got) != 3 || got["sda"] != (Sleep{Changed: b.now.Unix(), Wakes: 1}) || !got["sdb"].Asleep || got["sdc"].Asleep {
		t.Errorf("%+v", got)
	}

	// Another disk with the same name starts anew, and one that is gone is forgotten.
	b.set("sdb", "1", 9, 101)
	if err := os.RemoveAll(filepath.Join(b.blocks, "sda")); err != nil {
		t.Fatal(err)
	}
	b.pass(1)
	if got := ReadStatus(b.status); len(got) != 2 || got["sdb"].Asleep {
		t.Errorf("%+v", got)
	}
}

func TestSomeDisksStayAwake(t *testing.T) {
	for name, test := range map[string]struct {
		answer, stop storage.Result
		stops, asks  int
		asleep       bool
	}{
		"self-test":         {answer: storage.Result{Stdout: selfTest}, asks: 2},
		"SAS":               {answer: storage.Result{Stdout: `{"device":{"protocol":"SCSI"}}`}, asks: 1},
		"without SMART":     {answer: storage.Result{Stdout: `{"device":{"protocol":"ATA"}}`}, asks: 1},
		"sleeps already":    {answer: storage.Result{Code: asleepExit, Stdout: "{}"}, asks: 1, asleep: true},
		"refuses":           {answer: storage.Result{Stdout: quiet}, stop: storage.Result{Code: 4}, stops: 1, asks: 1},
		"old failures":      {answer: storage.Result{Stdout: quiet}, stop: storage.Result{Code: 64}, stops: 1, asks: 1, asleep: true},
		"unreadable answer": {answer: storage.Result{Code: 1, Stdout: "no"}, asks: 1},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.answers["sda"], b.answers["stop sda"] = test.answer, test.stop
			b.set("sda", "1", 1, 1)
			b.pass(0)
			b.pass(31)
			b.pass(1)
			if len(b.stopped) != test.stops || b.asked != test.asks || ReadStatus(b.status)["sda"].Asleep != test.asleep {
				t.Errorf("stopped %v, asked %d, %+v", b.stopped, b.asked, ReadStatus(b.status))
			}
		})
	}
}

func night(t *testing.T, answer func(line string) storage.Result) (*Switch, *[]string) {
	now := time.Date(2026, 12, 27, 23, 50, 0, 0, time.UTC)
	lines := &[]string{}
	s := NewSwitch([]string{"nas-disk-test@*"}, func(argv ...string) (storage.Result, error) {
		line := strings.Join(argv, " ")
		*lines = append(*lines, line)
		return answer(line), nil
	})
	s.now = func() time.Time { return now }
	s.pause = func(pause time.Duration) { now = now.Add(pause) }
	s.lock = func(fn func() error) error { return fn() }
	return s, lines
}

func status(scan string) storage.Result {
	return storage.Result{Stdout: `{"pools":{"tank":{"state":"ONLINE","scan_stats":` + scan + `}}}`}
}

func TestOffSetsTheAlarmFirst(t *testing.T) {
	attempts := 0
	s, lines := night(t, func(line string) storage.Result {
		switch {
		case strings.HasPrefix(line, "systemctl list-units"):
			if attempts++; attempts == 1 {
				return storage.Result{Stdout: "nas-disk-test@a.service loaded active running Test\n"}
			}
		case strings.HasPrefix(line, "zpool"):
			if attempts == 2 {
				return status(`{"function":"SCRUB","state":"SCANNING"}`)
			}
			return status(`{"function":"SCRUB","state":"FINISHED"}`)
		}
		return storage.Result{}
	})
	if err := s.Off("07:00"); err != nil {
		t.Fatal(err)
	}
	wake := time.Date(2026, 12, 28, 7, 0, 0, 0, time.UTC).Unix()
	want := []string{fmt.Sprintf("rtcwake --mode no --time %d", wake), "systemctl poweroff --no-block"}
	if got := *lines; attempts != 3 || !slices.Equal(got[len(got)-2:], want) || strings.Count(strings.Join(got, "\n"), "poweroff") != 1 {
		t.Errorf("%d attempts: %q", attempts, got)
	}
}

func TestOffLeavesTheNASOn(t *testing.T) {
	off := func(s *Switch, lines *[]string, wake string, fails bool) {
		t.Helper()
		if err := s.Off(wake); (err != nil) != fails || strings.Contains(strings.Join(*lines, "\n"), "poweroff") {
			t.Errorf("%v: %q", err, *lines)
		}
	}
	idle := func(line string) storage.Result { return status("{}") }
	s, lines := night(t, func(line string) storage.Result {
		if strings.HasPrefix(line, "systemctl") {
			return storage.Result{}
		}
		return status(`{"function":"RESILVER","state":"SCANNING"}`)
	})
	off(s, lines, "07:00", false) // the pool works the whole night
	off(s, lines, "7 o'clock", true)

	s, lines = night(t, idle)
	off(s, lines, "00:10", false) // too short
	s.lock = func(func() error) error { return &oplock.OperationBusyError{Message: "A backup runs"} }
	off(s, lines, "07:00", false)

	s, lines = night(t, func(line string) storage.Result {
		if strings.HasPrefix(line, "rtcwake") {
			return storage.Result{Code: 1, Stderr: "no alarm"}
		}
		if strings.HasPrefix(line, "systemctl") {
			return storage.Result{}
		}
		return status("{}")
	})
	off(s, lines, "07:00", true)
}
