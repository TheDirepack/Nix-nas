// Package power lets idle disks sleep, and turns the NAS off at night. A disk
// is stopped only if storageplanrule allows it.
package power

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// StatusFile tells Cockpit which disks sleep.
const StatusFile = "/run/nas-power/disks.json"

// Sleep is what is known about the rest of one disk.
type Sleep struct {
	Asleep bool `json:"asleep"`
	// Changed is when the disk last fell asleep or woke up, in Unix time.
	Changed int64 `json:"changed"`
	// Wakes counts how often it woke up since the daemon started.
	Wakes int `json:"wakes"`
}

type disk struct {
	Sleep
	// sequence tells a new disk from an old one with the same name.
	sequence, counters string
	quietSince         time.Time
	unfit              bool
}

// Sleeper stops the disks that nobody uses.
type Sleeper struct {
	limit  time.Duration
	run    storage.Run
	blocks string
	status string
	disks  map[string]*disk
}

// NewSleeper returns a sleeper for the disks of this host.
func NewSleeper(limit time.Duration, run storage.Run) *Sleeper {
	return &Sleeper{limit: limit, run: run, blocks: "/sys/block", status: StatusFile, disks: map[string]*disk{}}
}

func read(parts ...string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(parts...)) // #nosec G304 -- kernel metadata of a block device.
	return strings.TrimSpace(string(raw)), err
}

// Round looks at every disk once.
func (s *Sleeper) Round(now time.Time) error {
	entries, err := os.ReadDir(s.blocks)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "sd") {
			continue
		}
		err := s.look(name, now)
		if errors.Is(err, fs.ErrNotExist) {
			continue // The disk can disappear at any moment.
		}
		if err != nil {
			log.Printf("%s: %v", name, err)
		}
		present[name] = true
	}
	maps.DeleteFunc(s.disks, func(name string, _ *disk) bool { return !present[name] })
	return s.save()
}

func (s *Sleeper) look(name string, now time.Time) error {
	dir := filepath.Join(s.blocks, name)
	rotational, err := read(dir, "queue/rotational")
	if err != nil {
		return err
	}
	sequence, err := read(dir, "diskseq")
	if err != nil {
		return err
	}
	stat, err := read(dir, "stat")
	if err != nil {
		return err
	}
	fields := strings.Fields(stat)
	if len(fields) < 7 {
		return fmt.Errorf("unexpected counters: %q", stat)
	}
	counters := fields[2] + " " + fields[6] // sectors read and written
	known := s.disks[name]
	if known == nil || known.sequence != sequence {
		known = &disk{sequence: sequence, counters: counters, quietSince: now, Sleep: Sleep{Changed: now.Unix()}}
		s.disks[name] = known
	}
	moved := known.counters != counters
	next := storageplanrule.NextRest(rotational == "1" && !known.unfit, known.Asleep, moved,
		int(now.Sub(known.quietSince)/time.Second), int(s.limit/time.Second))
	if moved {
		known.counters, known.quietSince = counters, now
		if known.Asleep {
			log.Printf("%s woke up after %s", name, now.Sub(time.Unix(known.Changed, 0)).Round(time.Minute))
			known.Sleep = Sleep{Changed: now.Unix(), Wakes: known.Wakes + 1}
		}
	}
	if next != storageplanrule.AskDisk {
		return nil
	}
	return s.stop(name, known, now)
}

// asleepExit is the exit status that smartctl gives for a disk that sleeps.
const asleepExit = 3

func (s *Sleeper) stop(name string, known *disk, now time.Time) error {
	path := "/dev/" + name
	result, err := s.run("smartctl", "--json", "--nocheck=standby,"+strconv.Itoa(asleepExit), "--capabilities", path)
	if err != nil {
		return err
	}
	if result.Code != asleepExit {
		var answer struct {
			Device struct {
				Protocol string `json:"protocol"`
			} `json:"device"`
			Data struct {
				Test struct {
					Status *struct {
						Value int `json:"value"`
					} `json:"status"`
				} `json:"self_test"`
			} `json:"ata_smart_data"`
		}
		if err := json.Unmarshal([]byte(result.Stdout), &answer); err != nil {
			known.unfit = true
			return fmt.Errorf("the disk stays awake, because smartctl gave an unexpected answer: %w", err)
		}
		status := answer.Data.Test.Status
		// The upper half of the value is 15 while a self-test runs.
		testing := status != nil && status.Value>>4 == 15
		if !storageplanrule.MayStop(answer.Device.Protocol == "ATA", status != nil, testing) {
			if !testing {
				known.unfit = true
				log.Printf("%s stays awake, because it does not tell whether it runs a self-test", name)
			}
			return nil
		}
		result, err = s.run("smartctl", "--set=standby,now", path)
		if err != nil {
			return err
		}
		// The higher bits tell about the health of the disk, not about this command.
		if result.Code&7 != 0 {
			known.unfit = true
			return fmt.Errorf("the disk stays awake, because it refused to stop: %s", strings.TrimSpace(result.Stdout+result.Stderr))
		}
	}
	log.Printf("%s sleeps", name)
	known.Asleep, known.Changed = true, now.Unix()
	return nil
}

func (s *Sleeper) save() error {
	view := map[string]Sleep{}
	for name, known := range s.disks {
		if !known.unfit {
			view[name] = known.Sleep
		}
	}
	raw, err := json.Marshal(view)
	if err != nil {
		return err
	}
	if written, err := os.ReadFile(s.status); err == nil && string(written) == string(raw) {
		return nil
	}
	return statefile.Write(s.status, raw, 0o644)
}

// ReadStatus returns the rest of the disks by kernel name. Without the daemon
// there is none.
func ReadStatus(path string) map[string]Sleep {
	view := map[string]Sleep{}
	raw, err := os.ReadFile(path) // #nosec G304 -- the status file of the daemon.
	if err != nil || json.Unmarshal(raw, &view) != nil {
		return nil
	}
	return view
}
