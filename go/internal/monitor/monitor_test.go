package monitor

import (
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/alert"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const mounts = `21 1 0:20 / / rw shared:1 - ext4 /dev/sda1 rw
22 1 0:21 / /nix/store ro shared:2 - ext4 /dev/sda1 ro
23 1 0:22 / /run rw shared:3 - tmpfs tmpfs rw
24 1 0:23 / /tank/media/a\040b rw - zfs tank/nas/media rw
25 1 0:24 / /tank rw - zfs tank/nas rw
26 1 0:25 / /tank/apps/x/merged rw - overlay overlay rw
`

// machine is a Host with files and answers of commands that a test sets.
type machine struct {
	t       *testing.T
	host    Host
	sender  *alert.Sender
	now     time.Time
	answers map[string]nascommon.CommandResult
	calls   []string
	free    map[string]uint64 // of 1000 blocks
}

var settings = Settings{
	Alerts: true, Units: []string{"nas-*"}, Reported: []string{"nas-doctor", "nas-disk-test@"}, Timers: []string{"b.timer"},
	StorageRoot: "/tank", WarningPercent: 15, CriticalPercent: 8, Celsius: 50, DiskHealth: true, UPS: "office@localhost",
}

func newMachine(t *testing.T) *machine {
	m := &machine{t: t, now: time.Unix(1_800_000_000, 0), free: map[string]uint64{"/": 500, "/tank": 900}, answers: map[string]nascommon.CommandResult{
		"upsc office@localhost": {Stdout: "battery.charge: 90.5\nbattery.runtime: 1830\nups.load: nan\nups.status: OL CHRG\n"},
	}}
	root := t.TempDir()
	m.host = Host{Root: root, Run: func(argv []string, _ nascommon.RunOptions) (nascommon.CommandResult, error) {
		call := strings.Join(argv, " ")
		m.calls = append(m.calls, call)
		return m.answers[call], nil
	}, Blocks: func(path string) (uint64, uint64, uint64, error) {
		free, known := m.free[path]
		if !known {
			return 0, 0, 0, errors.New("gone")
		}
		return 1100, free + 100, free, nil
	}}
	m.sender = alert.NewSender(filepath.Join(t.TempDir(), "alerts"), t.TempDir(), "http://127.0.0.1:1")
	m.sender.Now = func() time.Time { return m.now }
	m.write("proc/stat", "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 1 1 1\n")
	m.write("proc/meminfo", "MemTotal:       1000 kB\nMemFree: 1 kB\nMemAvailable:    400 kB\n")
	m.write("proc/self/mountinfo", mounts)
	m.write("sys/block/sda/x", "")
	m.write("sys/block/zram0/x", "")
	m.disk(40, true)
	return m
}

func (m *machine) write(path, text string) {
	m.t.Helper()
	path = filepath.Join(m.host.Root, path)
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(text), 0o600)); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) disk(celsius int, passed bool) {
	raw, _ := json.Marshal(map[string]any{"temperature": map[string]int{"current": celsius}, "smart_status": map[string]bool{"passed": passed}})
	m.answers["smartctl --json --nocheck=standby --health --attributes /dev/sda"] = nascommon.CommandResult{ReturnCode: 64, Stdout: string(raw)}
}

func (m *machine) failed(units string) {
	m.answers["systemctl list-units --all --state=failed --plain --no-legend --full -- nas-*"] = nascommon.CommandResult{Stdout: units}
}

// after runs the watch for some minutes and returns the alerts since.
func (m *machine) after(minutes int) []alert.Message {
	m.t.Helper()
	for range minutes {
		m.now = m.now.Add(time.Minute)
		if err := Watch(m.host, settings, m.sender); err != nil {
			m.t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(m.sender.Directory, "*.alert"))
	var messages []alert.Message
	for _, file := range files {
		raw, err := os.ReadFile(file)
		var message alert.Message
		if err := errors.Join(err, json.Unmarshal(raw, &message), os.Remove(file)); err != nil {
			m.t.Fatal(err)
		}
		messages = append(messages, message)
	}
	return messages
}

func (m *machine) expect(got []alert.Message, want ...string) {
	m.t.Helper()
	titles := make([]string, 0, len(got))
	for _, message := range got {
		titles = append(titles, message.Title)
	}
	slices.Sort(titles)
	if !slices.Equal(titles, want) {
		m.t.Fatalf("alerts %q, want %q", titles, want)
	}
}

func TestMeasurements(t *testing.T) {
	m := newMachine(t)
	before, err := m.host.processor()
	if _, ok := before.since(counters{}); err != nil || ok {
		t.Fatalf("%+v %v", before, err)
	}
	m.write("proc/stat", "cpu  130 0 120 740 110 0 0 0 9 0\n")
	now, _ := m.host.processor()
	if busy, ok := now.since(before); !ok || busy != 50 {
		t.Errorf("processor: %v %v", busy, ok)
	}
	if _, ok := before.since(now); ok {
		t.Error("counters that began again must give no value")
	}
	if used, err := m.host.memory(); err != nil || used != 60 {
		t.Errorf("memory: %v %v", used, err)
	}
	m.write("proc/spl/kstat/zfs/arcstats", "9 1 0x01\nname type data\nc_min 4 102400\nsize 4 409600\n")
	if used, err := m.host.memory(); err != nil || math.Round(used) != 30 {
		t.Errorf("memory with the cache of ZFS: %v %v", used, err)
	}
	if used, err := m.host.space(); err != nil || !maps.Equal(used, map[string]float64{"/": 50, "/tank": 10}) {
		t.Errorf("space: %v %v", used, err)
	}
	if disks, err := m.host.disks(); err != nil || !maps.Equal(disks, map[string]Disk{"sda": {Celsius: 40}}) {
		t.Errorf("disks: %v %v", disks, err)
	}
	for _, path := range []string{"proc/stat", "proc/meminfo"} {
		m.write(path, "other\n")
	}
	_, cpuErr := m.host.processor()
	if _, err := m.host.memory(); cpuErr == nil || err == nil {
		t.Error("a file of another form must be an error")
	}
}

func TestAProblemIsReportedOnceItLastsAndWhenItEnds(t *testing.T) {
	m := newMachine(t)
	m.expect(m.after(3))
	m.disk(60, true)
	m.expect(m.after(10))
	m.disk(40, true)
	m.expect(m.after(5)) // too short for an alert, so no end either
	m.disk(60, true)
	got := m.after(15)
	m.expect(got, "Disk temperature is high")
	if got[0].Priority != alert.High || !strings.HasPrefix(got[0].Text, "sda has 60 °C.") {
		t.Fatalf("%+v", got)
	}
	if open, _, err := Open(m.sender.Directory); err != nil || len(open) != 1 || open[0].Text != "sda has 60 °C." {
		t.Fatalf("%+v %v", open, err)
	}
	m.expect(m.after(230))
	m.expect(m.after(10), "Disk temperature is high")
	m.disk(40, true)
	got = m.after(5)
	m.expect(got, "Resolved: Disk temperature is high")
	if got[0].Priority != alert.Quiet {
		t.Fatalf("%+v", got)
	}
	if open, _, err := Open(m.sender.Directory); err != nil || len(open) != 0 {
		t.Fatalf("%+v %v", open, err)
	}
}

func TestEveryKindOfProblem(t *testing.T) {
	m := newMachine(t)
	m.expect(m.after(1))
	m.free = map[string]uint64{"/": 100, "/tank": 50}
	m.disk(40, false)
	m.failed("nas-doctor.service loaded failed failed X\nnas-disk-test@sda.service loaded failed failed X\nnas-other.service loaded failed failed X\n")
	m.answers["upsc office@localhost"] = nascommon.CommandResult{Stdout: "ups.status: OB LB RB\n"}
	m.answers["systemctl is-active --quiet b.timer"] = nascommon.CommandResult{ReturnCode: 3}
	got := m.after(60)
	m.expect(got, "A systemd unit failed", "Filesystem space is critically low", "Filesystem space is low", "SMART health check failed",
		"The UPS battery is nearly empty", "The UPS battery must be replaced", "The power is out and the UPS runs on battery")
	for _, message := range got {
		if message.Title == "A systemd unit failed" && !strings.HasPrefix(message.Text, "nas-other.service is") ||
			message.Title == "Filesystem space is low" && !strings.HasPrefix(message.Text, "/ has 10%") {
			t.Errorf("%+v", message)
		}
	}
	m.expect(m.after(2), "A backup schedule stopped")
}

func TestAFailedMeasurementNeitherBeginsNorEndsAProblem(t *testing.T) {
	m := newMachine(t)
	m.failed("nas-other.service loaded failed failed X\n")
	m.expect(m.after(3), "A systemd unit failed")
	m.answers["systemctl list-units --all --state=failed --plain --no-legend --full -- nas-*"] = nascommon.CommandResult{ReturnCode: 1, Stderr: "no bus"}
	m.now = m.now.Add(time.Minute)
	if err := Watch(m.host, settings, m.sender); err == nil || !strings.Contains(err.Error(), "no bus") {
		t.Fatalf("the failure is not reported: %v", err)
	}
	m.failed("nas-other.service loaded failed failed X\n")
	m.expect(m.after(1))
	m.failed("")
	m.expect(m.after(1), "Resolved: A systemd unit failed")
}

func TestARestartDoesNotCountAsPartOfAProblem(t *testing.T) {
	m := newMachine(t)
	m.free["/"] = 100
	m.expect(m.after(14))
	m.now = m.now.Add(time.Hour)
	m.expect(m.after(15))
	m.expect(m.after(1), "Filesystem space is low")
	if err := os.WriteFile(filepath.Join(m.sender.Directory, stateName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.expect(m.after(16), "Filesystem space is low")
}

func TestChartsReadTheHistory(t *testing.T) {
	m := newMachine(t)
	begin := m.now.Unix()
	for minute := range 120 {
		m.write("proc/stat", "cpu  "+strings.Repeat("9", 1+minute/30)+" 0 0 "+strings.Repeat("9", 2+minute/20)+" 0 0 0 0 0 0\n")
		if minute == 60 {
			m.now = m.now.Add(30 * time.Minute) // the NAS was locked
		}
		m.after(1)
	}
	old := filepath.Join(m.sender.Directory, historyDirectory, "2020-01-01.jsonl")
	if err := os.WriteFile(old, []byte("{\"t\":"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.after(1)
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Error("the history keeps an old day")
	}
	end := begin + 10_800
	charts, err := Charts(m.sender.Directory, begin, end, 600)
	if err != nil || len(charts) != 5 {
		t.Fatalf("%+v %v", charts, err)
	}
	memory := charts[1].Series[0].Points
	if len(memory) != 14 || memory[0] != [2]int64{begin + 600, 600} || memory[7][0]-memory[6][0] != 1800 {
		t.Errorf("memory: %v", memory)
	}
	if space := charts[2].Series; len(space) != 2 || space[0].Name != "/" || space[1].Name != "/tank" || space[0].Points[0][1] != 500 {
		t.Errorf("space: %+v", space)
	}
	if heat := charts[3].Series; len(heat) != 1 || heat[0].Name != "sda" || heat[0].Points[0][1] != 400 {
		t.Errorf("temperature: %+v", heat)
	}
	if ups := charts[4].Series; len(ups) != 1 || ups[0].Name != "Battery charge" || ups[0].Points[0][1] != 900 {
		t.Errorf("UPS: %+v", ups)
	}
	if empty, err := Charts(t.TempDir(), begin, end, 600); err != nil || empty[0].Series == nil || len(empty) != 4 {
		t.Errorf("no history: %+v %v", empty, err)
	}
}

func TestTheStateOfTheUPS(t *testing.T) {
	m := newMachine(t)
	m.after(1)
	_, ups, err := Open(m.sender.Directory)
	if err != nil || ups == nil || ups.Read != m.now.Unix() || strings.Join(ups.Flags, " ") != "OL CHRG" || *ups.Charge != 90 || *ups.Minutes != 30 || ups.Load != nil {
		t.Fatalf("%+v %v", ups, err)
	}
	m.answers["upsc office@localhost"] = nascommon.CommandResult{Stdout: "ups.status: OB\n"}
	m.expect(m.after(2), "The power is out and the UPS runs on battery")
	// A UPS that stops to answer shows no old state but an empty list, which Cockpit needs, and its problem does not end.
	for _, answer := range []nascommon.CommandResult{{ReturnCode: 1, Stderr: "Error: Data stale"}, {Stdout: "ups.load: 5\n"}} {
		m.answers["upsc office@localhost"] = answer
		m.now = m.now.Add(time.Minute)
		if err := Watch(m.host, settings, m.sender); err != nil {
			t.Fatal(err) // it would stop the heartbeat, although alerts work
		}
		if open, ups, err := Open(m.sender.Directory); err != nil || ups == nil || ups.Flags == nil || len(ups.Flags) != 0 || ups.Load != nil || len(open) != 1 {
			t.Fatalf("%+v %+v %v", open, ups, err)
		}
	}
	m.expect(m.after(3))
	got := m.after(1)
	m.expect(got, "The UPS does not answer")
	if !strings.Contains(got[0].Text, "the UPS office@localhost reports no state") {
		t.Errorf("%+v", got)
	}
	m.answers["upsc office@localhost"] = nascommon.CommandResult{Stdout: "ups.status: OL\n"}
	m.expect(m.after(1), "Resolved: The UPS does not answer", "Resolved: The power is out and the UPS runs on battery")
}

func TestAChartShowsTheHighestLines(t *testing.T) {
	all := lines{}
	for index := range 12 {
		all.add(string(rune('a'+index)), 1, 2, float64((index*5)%12))
	}
	got := all.series(0, 60, func(b bucket) float64 { return b.highest })
	names := ""
	for _, series := range got {
		names += series.Name
	}
	if names != "bceghijl" || got[0].Points[0][0] != 120 {
		t.Fatalf("%s %+v", names, got)
	}
}
