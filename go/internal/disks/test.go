package disks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Records is where the results of the tests are.
const Records = "/var/lib/nas-disk-test"

// States of a test.
const (
	Running = "running"
	Passed  = "passed"
	Failed  = "failed"
	Stopped = "stopped"
)

// Record is the last test of a disk.
type Record struct {
	State string `json:"state"`
	// Step is what the test does now.
	Step     string    `json:"step,omitempty"`
	Percent  int       `json:"percent"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	Notes    []string  `json:"notes,omitempty"`
}

func testUnit(path string) (syspath.Unit, error) {
	return syspath.NewUnit("nas-disk-test@" + filepath.Base(path) + ".service")
}

func (m *Manager) recordPath(path string) string {
	return filepath.Join(m.records, filepath.Base(path)+".json")
}

func (m *Manager) record(path string) *Record {
	record := &Record{}
	if raw, err := statefile.Decode(m.recordPath(path), false, record); err != nil || raw == nil {
		return nil
	}
	if record.State == Running && !m.testRuns(path) {
		// The NAS was switched off, for example.
		record.State = Stopped
	}
	return record
}

func (m *Manager) testRuns(path string) bool {
	unit, err := testUnit(path)
	if err != nil {
		return false
	}
	result, err := m.run("systemctl", "is-active", unit.String())
	state := strings.TrimSpace(result.Stdout)
	return err == nil && (state == "active" || state == "activating" || state == "deactivating")
}

func (m *Manager) reviewTest(plan work, chosen []storage.Device) (work, error) {
	if len(chosen) != 1 {
		return work{}, errors.New("choose one disk")
	}
	unit, err := testUnit(chosen[0].StablePath)
	if err != nil {
		return work{}, fmt.Errorf("the name of this disk does not allow a test: %w", err)
	}
	plan.Facts = append(plan.Facts,
		"The disk runs its own long test. Then the NAS writes to every place of the disk and reads it back.",
		"This takes about a day for each 8 TB. The NAS works meanwhile, and the test ends when the NAS restarts.")
	plan.carryOut = func(setuprule.ApprovedDevices) error { return m.start("start", unit) }
	return plan, nil
}

func (m *Manager) start(verb string, unit syspath.Unit) error {
	result, err := m.run("systemctl", verb, "--no-block", unit.String())
	if err != nil {
		return err
	}
	if result.Code != 0 {
		return errors.New(strings.TrimSpace(result.Stderr))
	}
	return nil
}

// StopTest ends the test of a disk.
func (m *Manager) StopTest(path string) error {
	unit, err := testUnit(path)
	if err != nil {
		return err
	}
	return m.start("stop", unit)
}

// tester runs the test of one disk.
type tester struct {
	*Manager
	disk   string
	record Record
	poll   time.Duration
	// scan runs badblocks. Its output is the list of bad blocks, and it reports
	// its progress on progress.
	scan func(ctx context.Context, progress io.Writer, argv ...string) (string, error)
}

// Test is the program of the test unit. Its argument is the name of the disk in
// /dev/disk/by-id.
func Test(arguments []string, stderr io.Writer) int {
	if len(arguments) != 1 {
		fmt.Fprintln(stderr, "usage: nas-disk-test NAME")
		return 2
	}
	name, err := syspath.NewName(arguments[0])
	if err != nil {
		fmt.Fprintf(stderr, "nas-disk-test: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	t := &tester{
		Manager: New(), disk: "/dev/disk/by-id/" + name.String(), poll: 20 * time.Second,
		scan: func(ctx context.Context, progress io.Writer, argv ...string) (string, error) {
			command := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- fixed program, checked disk
			command.Stderr = progress
			output, err := command.Output()
			return string(output), err
		},
	}
	if err := t.test(ctx); err != nil {
		fmt.Fprintf(stderr, "nas-disk-test: %v\n", err)
		return 1
	}
	return 0
}

func (t *tester) save() error {
	return statefile.WriteJSON(t.recordPath(t.disk), t.record, 0o600)
}

// test returns an error for a disk that failed too, so that the unit fails and
// the administrator gets a message.
func (t *tester) test(ctx context.Context) error {
	now, err := t.look()
	if err != nil {
		return err
	}
	at := slices.IndexFunc(now.devices, func(d storage.Device) bool { return d.StablePath == t.disk && d.Type == "disk" })
	if at < 0 {
		return fmt.Errorf("%s is not connected", t.disk)
	}
	device := now.devices[at]
	if refusal := t.refusal(device); refusal != "" || now.used[device.Identity] {
		return fmt.Errorf("%s is in use or cannot be used %s", t.disk, refusal)
	}
	identity, err := storage.ReadIdentity(t.sysfs, t.disk, device.Identity)
	if err != nil {
		return err
	}
	t.record = Record{State: Running, Started: time.Now().UTC()}
	if err := t.save(); err != nil {
		return err
	}
	err = t.selfTest(ctx)
	if err == nil {
		err = t.surface(ctx, identity)
	}
	if err == nil && t.health(t.disk) == "failing" {
		err = errors.New("the disk says that it is about to fail")
	}
	t.record.State, t.record.Step, t.record.Finished = Passed, "", time.Now().UTC()
	if ctx.Err() != nil {
		t.record.State, err = Stopped, nil
		// The disk would go on by itself.
		_, _ = t.run("smartctl", "--abort", t.disk)
	} else if err != nil {
		t.record.State = Failed
		t.record.Notes = append(t.record.Notes, err.Error())
	}
	return errors.Join(err, t.save())
}

type selfTest struct {
	ATA *struct {
		SelfTest struct {
			Status struct {
				Text      string `json:"string"`
				Remaining *int   `json:"remaining_percent"`
				Passed    *bool  `json:"passed"`
			} `json:"status"`
		} `json:"self_test"`
	} `json:"ata_smart_data"`
	NVMe *struct {
		Now struct {
			Value int `json:"value"`
		} `json:"current_self_test_operation"`
		Percent int `json:"current_self_test_completion_percent"`
		Table   []struct {
			Result struct {
				Value int    `json:"value"`
				Text  string `json:"string"`
			} `json:"self_test_result"`
		} `json:"table"`
	} `json:"nvme_self_test_log"`
	// SCSI is the newest entry of a SAS disk.
	SCSI *struct {
		Result struct {
			Value int    `json:"value"`
			Text  string `json:"string"`
		} `json:"result"`
	} `json:"scsi_self_test_0"`
}

// scsiRunning is the result of a SAS self-test that is not over.
const scsiRunning = 15

// progress reads how far a self-test is. A test that is over is done, and failed
// says what it found. Only a disk that reports a success has passed.
func (s selfTest) progress() (percent int, done, passed bool, failed string) {
	switch {
	case s.ATA != nil && s.ATA.SelfTest.Status.Remaining != nil:
		return 100 - *s.ATA.SelfTest.Status.Remaining, false, false, ""
	case s.ATA != nil && s.ATA.SelfTest.Status.Passed != nil:
		if passed := *s.ATA.SelfTest.Status.Passed; !passed {
			return 100, true, false, s.ATA.SelfTest.Status.Text
		}
		return 100, true, true, ""
	case s.NVMe != nil && s.NVMe.Now.Value != 0:
		return s.NVMe.Percent, false, false, ""
	case s.NVMe != nil && len(s.NVMe.Table) != 0:
		return result(s.NVMe.Table[0].Result.Value, s.NVMe.Table[0].Result.Text)
	case s.SCSI != nil && s.SCSI.Result.Value == scsiRunning:
		return 0, false, false, ""
	case s.SCSI != nil:
		return result(s.SCSI.Result.Value, s.SCSI.Result.Text)
	}
	return 100, true, false, ""
}

func result(value int, text string) (percent int, done, passed bool, failed string) {
	if value != 0 {
		return 100, true, false, text
	}
	return 100, true, true, ""
}

func (t *tester) selfTest(ctx context.Context) error {
	t.record.Step = "Self-test of the disk"
	started, err := t.run("smartctl", "--json", "--test=long", t.disk)
	// The higher bits report old problems of the disk.
	if err != nil || started.Code&7 != 0 {
		t.record.Notes = append(t.record.Notes, "The disk has no self-test, so only its surface was tested.")
		return t.save()
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(t.poll):
		}
		answer, err := t.run("smartctl", "--json", "--capabilities", "--log=selftest", t.disk)
		if err != nil {
			return err
		}
		var state selfTest
		if err := json.Unmarshal([]byte(answer.Stdout), &state); err != nil {
			return fmt.Errorf("smartctl gave an unexpected answer: %w", err)
		}
		percent, done, passed, failed := state.progress()
		if failed != "" {
			return fmt.Errorf("the self-test of the disk failed: %s", failed)
		}
		if done && !passed {
			t.record.Notes = append(t.record.Notes, "The disk does not say how its self-test ended.")
		}
		if done {
			return nil
		}
		t.record.Percent = percent
		if err := t.save(); err != nil {
			return err
		}
	}
}

// blockSize keeps the number of blocks below the limit of badblocks, 2^32.
func blockSize(sectors int) int {
	size := 4096
	for sectors/(size/512) >= 1<<32-1 {
		size *= 2
	}
	return size
}

func (t *tester) surface(ctx context.Context, identity setuprule.DeviceIdentity) error {
	sectors, err := strconv.Atoi(identity.Size)
	if err != nil {
		return err
	}
	// The self-test may have taken a day.
	if err := t.verify([]setuprule.DeviceIdentity{identity}); err != nil {
		return err
	}
	t.record.Step, t.record.Percent = "Writing", 0
	if err := t.save(); err != nil {
		return err
	}
	size := blockSize(sectors)
	// It ends after a hundred bad blocks, opens the disk for itself alone, and
	// reads back what it wrote.
	bad, err := t.scan(ctx, &scanProgress{t: t}, "badblocks", "-w", "-s", "-e", "100", "-t", "random",
		"-b", strconv.Itoa(size), "-c", strconv.Itoa(4<<20/size), t.disk)
	if found := len(strings.Fields(bad)); found != 0 {
		return fmt.Errorf("the disk has at least %d bad places of %d KiB", found, size/1024)
	}
	if err != nil {
		return fmt.Errorf("the test of the surface ended early: %w", err)
	}
	return nil
}

// scanProgress reads the line that badblocks writes over and over.
type scanProgress struct {
	t    *tester
	tail string
}

func (p *scanProgress) Write(raw []byte) (int, error) {
	p.tail += string(raw)
	if strings.Contains(p.tail, "Reading and comparing") {
		p.t.record.Step = "Reading back"
	}
	if at := strings.LastIndex(p.tail, "% done"); at >= 0 {
		fields := strings.FieldsFunc(p.tail[:at], func(r rune) bool { return r == ' ' || r == '\b' || r == ':' })
		if len(fields) != 0 {
			if value, err := strconv.ParseFloat(fields[len(fields)-1], 64); err == nil && int(value) != p.t.record.Percent {
				p.t.record.Percent = int(value)
				if err := p.t.save(); err != nil {
					return 0, err
				}
			}
		}
	}
	// Enough for one line, which can arrive in parts.
	if len(p.tail) > 100 {
		p.tail = p.tail[len(p.tail)-100:]
	}
	return len(raw), nil
}
