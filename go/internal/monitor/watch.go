package monitor

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/alert"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

const (
	stateName = "problems.json"
	// repeatAfter reminds of a problem that lasts.
	repeatAfter = 4 * time.Hour
	// maxPause separates two runs of the timer from a restart or an unlock. The time in
	// between counts for no problem.
	maxPause = 5 * time.Minute
	// disksEvery is how often the disks are asked.
	disksEvery = 5 * time.Minute
)

// Problem is one present problem. Times are Unix seconds.
type Problem struct {
	Title    string `json:"title"`
	Text     string `json:"text"`
	Critical bool   `json:"critical"`
	Since    int64  `json:"since"`
	Told     int64  `json:"told,omitempty"` // the last alert, or 0
}

type state struct {
	Checked   int64              `json:"checked"`
	Processor counters           `json:"processor"`
	Disks     map[string]Disk    `json:"disks"`
	DisksRead int64              `json:"disksRead"`
	Problems  map[string]Problem `json:"problems"`
	UPS       *UPS               `json:"ups,omitempty"` // missing without a UPS
}

// rule is one kind of problem. found holds a text for each thing that has it.
type rule struct {
	name   string
	after  time.Duration // how long the problem lasts before its alert
	urgent bool
	title  string
	found  map[string]string
	// unknown means that the measurement failed, so a known problem goes on.
	unknown bool
}

// Watch measures the host, adds a sample to the history in the directory of the
// sender, and stores an alert for each problem that has lasted long enough, that lasts
// on, or that ended. A measurement that fails neither begins nor ends a problem, except
// for a UPS that does not answer, which is a problem itself.
func Watch(host Host, settings Settings, sender *alert.Sender) error {
	path := filepath.Join(sender.Directory, stateName)
	var earlier state
	// A damaged file costs one repeated alert for each problem, not all later alerts.
	// #nosec G304 -- a fixed name in the private directory
	if raw, err := os.ReadFile(path); err == nil && json.Unmarshal(raw, &earlier) != nil {
		earlier = state{}
	}
	now := sender.Now().Unix()
	after := state{Checked: now, Disks: earlier.Disks, DisksRead: earlier.DisksRead, Problems: map[string]Problem{}}
	measured := sample{Time: now}

	processor, failure := host.processor()
	after.Processor = processor
	if busy, ok := processor.since(earlier.Processor); ok {
		measured.CPU = &busy
	}
	memory, err := host.memory()
	if err == nil {
		measured.Memory = &memory
	}
	space, spaceErr := host.space()
	measured.Space = space
	var disksErr error
	if since := now - earlier.DisksRead; since < 0 || since >= int64(disksEvery/time.Second) {
		if after.Disks, disksErr = host.disks(); disksErr == nil {
			after.DisksRead = now
			measured.Temperature = map[string]float64{}
			for name, disk := range after.Disks {
				if disk.Celsius > 0 {
					measured.Temperature[name] = disk.Celsius
				}
			}
		}
	}
	var upsErr error
	if settings.UPS != "" {
		var ups UPS
		ups, upsErr = host.ups(settings.UPS)
		ups.Read = now
		after.UPS = &ups
		measured.Battery, measured.Load = ups.Charge, ups.Load
	}
	failure = errors.Join(failure, err, store(sender.Directory, measured))

	if settings.Alerts {
		rules, err := settings.rules(host, space, spaceErr, after.Disks, disksErr, after.UPS, upsErr)
		failure = errors.Join(failure, err)
		paused := now-earlier.Checked > int64(maxPause/time.Second) || now < earlier.Checked
		for _, rule := range rules {
			for thing, text := range rule.found {
				key := rule.name + " " + thing
				problem := Problem{Title: rule.title, Text: one(text), Critical: rule.urgent, Since: now}
				if known, found := earlier.Problems[key]; found {
					problem.Told = known.Told
					if known.Told != 0 || !paused {
						problem.Since = known.Since
					}
				}
				after.Problems[key] = problem
			}
			for key, problem := range earlier.Problems {
				if _, still := after.Problems[key]; !still && rule.unknown && strings.HasPrefix(key, rule.name+" ") {
					after.Problems[key] = problem
				}
			}
			for _, key := range slices.Sorted(maps.Keys(after.Problems)) {
				problem := after.Problems[key]
				if !strings.HasPrefix(key, rule.name+" ") || !problem.due(now, rule.after) {
					continue
				}
				if err := sender.Add(problem.message()); err != nil {
					return err
				}
				problem.Told = now
				after.Problems[key] = problem
			}
		}
		for _, key := range slices.Sorted(maps.Keys(earlier.Problems)) {
			problem := earlier.Problems[key]
			if _, still := after.Problems[key]; still || problem.Told == 0 {
				continue
			}
			if err := sender.Add(alert.Message{Title: "Resolved: " + problem.Title, Text: problem.Text, Priority: alert.Quiet}); err != nil {
				return err
			}
		}
	}
	raw, err := json.Marshal(after)
	if err != nil {
		return err
	}
	return errors.Join(failure, statefile.WritePrivate(path, raw))
}

// rules compares the measurements with the limits. Its error is that of the measurements
// without a rule for their failure.
func (s Settings) rules(host Host, space map[string]float64, spaceErr error, disks map[string]Disk, disksErr error, ups *UPS, upsErr error) ([]rule, error) {
	scarce, full, hot, failing := map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}
	for path, used := range space {
		text := fmt.Sprintf("%s has %.0f%% available.", path, 100-used)
		if 100-used < s.WarningPercent && path != s.StorageRoot {
			scarce[path] = text
		}
		if 100-used < s.CriticalPercent {
			full[path] = text
		}
	}
	for name, disk := range disks {
		if disk.Celsius > s.Celsius {
			hot[name] = fmt.Sprintf("%s has %.0f °C.", name, disk.Celsius)
		}
		if disk.Failing && s.DiskHealth {
			failing[name] = name + " reports a failed SMART status."
		}
	}
	units, unitsErr := host.failedUnits(s)
	timers, timersErr := host.stoppedTimers(s)
	name, _, _ := strings.Cut(s.UPS, "@")
	flagged := func(flag, text string) map[string]string {
		if ups == nil || !slices.Contains(ups.Flags, flag) {
			return nil
		}
		return map[string]string{name: "The UPS " + name + " " + text}
	}
	silent := map[string]string{}
	if upsErr != nil {
		silent[name] = fmt.Sprintf("The NAS cannot read the UPS %s and may not turn off in time when the power fails: %v", name, upsErr)
	}
	texts := func(names []string, prefix, suffix string) map[string]string {
		found := map[string]string{}
		for _, name := range names {
			found[name] = prefix + name + suffix
		}
		return found
	}
	return []rule{
		{"unit", 2 * time.Minute, true, "A systemd unit failed", texts(units, "", " is in the failed state."), unitsErr != nil},
		{"space", 15 * time.Minute, false, "Filesystem space is low", scarce, spaceErr != nil},
		{"full", 5 * time.Minute, true, "Filesystem space is critically low", full, spaceErr != nil},
		{"hot", 10 * time.Minute, false, "Disk temperature is high", hot, disksErr != nil},
		{"smart", 2 * time.Minute, true, "SMART health check failed", failing, disksErr != nil},
		{"battery", time.Minute, false, "The power is out and the UPS runs on battery", flagged("OB", "runs on battery."), upsErr != nil},
		{"empty", 0, true, "The UPS battery is nearly empty", flagged("LB", "reports a low battery."), upsErr != nil},
		{"replace", 10 * time.Minute, false, "The UPS battery must be replaced", flagged("RB", "asks for a new battery."), upsErr != nil},
		{"silent", 5 * time.Minute, false, "The UPS does not answer", silent, false},
		{"schedule", time.Hour, true, "A backup schedule stopped", texts(timers, "No run of ", " is scheduled. For hangar-backup@nas.timer choose a repository in the job NAS of Hangar and enable the job. For another one read its status with systemctl, and nas-doctor."), timersErr != nil},
	}, errors.Join(unitsErr, spaceErr, disksErr, timersErr)
}

func (p Problem) due(now int64, after time.Duration) bool {
	if p.Told != 0 {
		return now-p.Told >= int64(repeatAfter/time.Second)
	}
	return now-p.Since >= int64(after/time.Second)
}

func (p Problem) message() alert.Message {
	priority := alert.High
	if p.Critical {
		priority = alert.Urgent
	}
	return alert.Message{Title: p.Title, Text: p.Text, Priority: priority}
}

// Open returns the problems that an alert has reported, the oldest first, and the last
// state of the UPS, or nil without one.
func Open(directory string) ([]Problem, *UPS, error) {
	raw, err := os.ReadFile(filepath.Join(directory, stateName)) // #nosec G304 -- a fixed name in the private directory
	if errors.Is(err, os.ErrNotExist) {
		return []Problem{}, nil, nil
	} else if err != nil {
		return nil, nil, err
	}
	var present state
	if err := json.Unmarshal(raw, &present); err != nil {
		return nil, nil, err
	}
	told := make([]Problem, 0, len(present.Problems))
	for _, problem := range present.Problems {
		if problem.Told != 0 {
			told = append(told, problem)
		}
	}
	slices.SortFunc(told, func(x, y Problem) int {
		if x.Since != y.Since {
			return int(x.Since - y.Since)
		}
		return strings.Compare(x.Title+x.Text, y.Title+y.Text)
	})
	return told, present.UPS, nil
}
