// Package monitor measures the NAS once a minute, keeps the history for the charts of
// Cockpit, and sends an alert for a problem that lasts.
package monitor

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

// Settings come from the configuration of the NAS.
type Settings struct {
	// Alerts is false on a NAS that only draws charts.
	Alerts bool `json:"alerts"`
	// Units are the patterns of the units that must not fail, and Reported those that
	// send an alert themselves. A name that ends in @ stands for all of its instances.
	Units    []string `json:"units"`
	Reported []string `json:"reported"`
	// Timers must wait for their next run while the NAS is unlocked.
	Timers []string `json:"timers"`
	// The daily check of the pool warns about StorageRoot.
	StorageRoot     string  `json:"storageRoot"`
	WarningPercent  float64 `json:"warningPercent"`
	CriticalPercent float64 `json:"criticalPercent"`
	Celsius         float64 `json:"celsius"`
	// DiskHealth is false when smartd watches the disks.
	DiskHealth bool `json:"diskHealth"`
	// UPS is the name of the UPS and its server, as upsc takes it, or empty.
	UPS string `json:"ups"`
}

// Disk is what a disk said about itself.
type Disk struct {
	Celsius float64 `json:"celsius,omitempty"`
	Failing bool    `json:"failing,omitempty"`
}

// UPS is what the UPS said. One that does not answer has no flags, and a value that it
// does not know is missing.
type UPS struct {
	Read int64 `json:"read"`
	// Flags are those of NUT, such as OB for a UPS that runs on battery.
	Flags   []string `json:"flags"`
	Charge  *int64   `json:"charge,omitempty"`  // of the battery, in percent
	Load    *int64   `json:"load,omitempty"`    // in percent of what the UPS can supply
	Minutes *int64   `json:"minutes,omitempty"` // that the battery would last
}

// counters are the ticks of the processor since the start.
type counters struct {
	Busy  uint64 `json:"busy"`
	Total uint64 `json:"total"`
}

// Host reads the measurements. Root is "/" except in tests.
type Host struct {
	Root string
	Run  func(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error)
	// Blocks returns the size of a file system, what is free, and what of it is not
	// kept for root.
	Blocks func(path string) (total, free, available uint64, err error)
}

// NewHost returns the present machine.
func NewHost() Host { return Host{Root: "/", Run: nascommon.RunCommand, Blocks: blocks} }

func (h Host) read(path string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(h.Root, path)) // #nosec G304 -- fixed files of the kernel
	return string(raw), err
}

func (h Host) run(argv ...string) (string, error) {
	result, err := h.Run(argv, nascommon.RunOptions{Timeout: 30 * time.Second})
	if err == nil && result.ReturnCode != 0 {
		err = fmt.Errorf("%s ended with status %d: %s", argv[0], result.ReturnCode, strings.TrimSpace(result.Stderr))
	}
	return result.Stdout, err
}

func (h Host) processor() (counters, error) {
	text, err := h.read("proc/stat")
	if err != nil {
		return counters{}, err
	}
	line, _, _ := strings.Cut(text, "\n")
	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return counters{}, errors.New("/proc/stat has another form")
	}
	var now counters
	// The later fields count the time of guests, which user and nice hold already.
	for index, field := range fields[1:9] {
		ticks, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return counters{}, err
		}
		now.Total += ticks
		if index != 3 && index != 4 { // idle, and waiting for a disk
			now.Busy += ticks
		}
	}
	return now, nil
}

// since returns the busy part of the time between two readings in percent. There is
// none after a restart, because the counters begin again.
func (c counters) since(earlier counters) (percent float64, ok bool) {
	if earlier.Total == 0 || c.Total <= earlier.Total || c.Busy < earlier.Busy {
		return 0, false
	}
	return 100 * float64(c.Busy-earlier.Busy) / float64(c.Total-earlier.Total), true
}

// memory returns the part of the memory that programs use, in percent.
func (h Host) memory() (float64, error) {
	text, err := h.read("proc/meminfo")
	if err != nil {
		return 0, err
	}
	total, available := column(text, "MemTotal:", 1), column(text, "MemAvailable:", 1)
	if total == 0 {
		return 0, errors.New("/proc/meminfo has another form")
	}
	// The kernel does not count the cache of ZFS as available, although ZFS gives it back.
	if cache, err := h.read("proc/spl/kstat/zfs/arcstats"); err == nil {
		available += max(0, column(cache, "size", 2)-column(cache, "c_min", 2)) / 1024
	}
	return 100 * max(0, 1-available/total), nil
}

// column returns a number from the line that begins with name, or 0.
func column(text, name string, index int) float64 {
	for line := range strings.Lines(text) {
		if fields := strings.Fields(line); len(fields) > index && fields[0] == name {
			value, _ := strconv.ParseFloat(fields[index], 64)
			return value
		}
	}
	return 0
}

// onDisk are the file systems that can fill up.
var onDisk = []string{"zfs", "btrfs", "ext4", "ext3", "ext2", "xfs", "vfat", "f2fs", "bcachefs", "exfat", "ntfs3"}

// space returns the used part of each file system in percent. All datasets of a pool
// share its space, and so do several mounts of one device, so each is listed once,
// at its shortest path.
func (h Host) space() (map[string]float64, error) {
	text, err := h.read("proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	places := map[string]string{}
	lines := bufio.NewScanner(strings.NewReader(text))
	for lines.Scan() {
		mount, source, ok := strings.Cut(lines.Text(), " - ")
		left, right := strings.Fields(mount), strings.Fields(source)
		if !ok || len(left) < 5 || len(right) < 2 || !slices.Contains(onDisk, right[0]) {
			continue
		}
		device := right[1]
		if right[0] == "zfs" {
			device, _, _ = strings.Cut(device, "/")
		}
		path := unescape.Replace(left[4])
		if known, found := places[device]; !found || len(path) < len(known) {
			places[device] = path
		}
	}
	used := make(map[string]float64, len(places))
	var failure error
	for _, path := range places {
		total, free, available, err := h.Blocks(path)
		if err != nil {
			failure = errors.Join(failure, fmt.Errorf("%s: %w", path, err))
			continue
		}
		// As df counts: the space that only root may fill is not available.
		full := total - free
		if full+available > 0 {
			used[path] = 100 * float64(full) / float64(full+available)
		}
	}
	return used, failure
}

func blocks(path string) (total, free, available uint64, err error) {
	var stat syscall.Statfs_t
	err = syscall.Statfs(path, &stat)
	return stat.Blocks, stat.Bfree, stat.Bavail, err
}

// unescape undoes what the kernel does to a path in mountinfo.
var unescape = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// disks asks each disk for its temperature and its health. A disk that sleeps stays
// asleep and is missing.
func (h Host) disks() (map[string]Disk, error) {
	entries, err := os.ReadDir(filepath.Join(h.Root, "sys/block"))
	if err != nil {
		return nil, err
	}
	found := map[string]Disk{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "sd") && !strings.HasPrefix(name, "nvme") {
			continue
		}
		// The exit status has a bit for each past problem, so only the answer counts.
		result, err := h.Run([]string{"smartctl", "--json", "--nocheck=standby", "--health", "--attributes", "/dev/" + name},
			nascommon.RunOptions{Timeout: 30 * time.Second})
		var answer struct {
			Temperature struct {
				Current float64 `json:"current"`
			} `json:"temperature"`
			Status *struct {
				Passed bool `json:"passed"`
			} `json:"smart_status"`
		}
		if err != nil || json.Unmarshal([]byte(result.Stdout), &answer) != nil {
			continue
		}
		disk := Disk{answer.Temperature.Current, answer.Status != nil && !answer.Status.Passed}
		if disk != (Disk{}) {
			found[name] = disk
		}
	}
	return found, nil
}

// failedUnits lists the failed units that send no alert themselves.
func (h Host) failedUnits(settings Settings) ([]string, error) {
	if len(settings.Units) == 0 {
		return nil, nil
	}
	output, err := h.run(append([]string{"systemctl", "list-units", "--all", "--state=failed", "--plain", "--no-legend", "--full", "--"}, settings.Units...)...)
	var failed []string
	for line := range strings.Lines(output) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		unit := fields[0]
		template := unit
		if at := strings.IndexByte(unit, '@'); at >= 0 {
			template = unit[:at+1]
		}
		if !slices.Contains(settings.Reported, strings.TrimSuffix(template, ".service")) {
			failed = append(failed, unit)
		}
	}
	return failed, err
}

// stoppedTimers lists the timers that wait for no run.
func (h Host) stoppedTimers(settings Settings) ([]string, error) {
	var stopped []string
	for _, timer := range settings.Timers {
		result, err := h.Run([]string{"systemctl", "is-active", "--quiet", timer}, nascommon.RunOptions{Timeout: 30 * time.Second})
		if err != nil {
			return nil, err
		}
		if result.ReturnCode != 0 {
			stopped = append(stopped, timer)
		}
	}
	return stopped, nil
}

// ups asks the UPS for its state.
func (h Host) ups(system string) (UPS, error) {
	text, err := h.run("upsc", system)
	if err != nil {
		return UPS{Flags: []string{}}, err
	}
	values := map[string]string{}
	for line := range strings.Lines(text) {
		name, value, _ := strings.Cut(line, ":")
		values[name] = strings.TrimSpace(value)
	}
	number := func(name string, unit float64) *int64 {
		value, err := strconv.ParseFloat(values[name], 64)
		if err != nil || !(value >= 0 && value < 1e9) { // also refuses NaN
			return nil
		}
		whole := int64(value / unit)
		return &whole
	}
	answer := UPS{
		Flags:  strings.Fields(values["ups.status"]),
		Charge: number("battery.charge", 1), Load: number("ups.load", 1), Minutes: number("battery.runtime", 60),
	}
	if len(answer.Flags) == 0 {
		return UPS{Flags: []string{}}, fmt.Errorf("the UPS %s reports no state", system)
	}
	return answer, nil
}
