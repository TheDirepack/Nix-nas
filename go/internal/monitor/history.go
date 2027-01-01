package monitor

import (
	"bufio"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	historyDirectory = "history"
	keepDays         = 31
	dayFormat        = "2006-01-02"
	// maxLines is the number of lines that a chart can show with distinct colors.
	maxLines = 8
)

// sample is one line of the history. A measurement that failed is missing.
type sample struct {
	Time        int64              `json:"t"`
	CPU         *float64           `json:"cpu,omitempty"`
	Memory      *float64           `json:"memory,omitempty"`
	Space       map[string]float64 `json:"space,omitempty"`
	Temperature map[string]float64 `json:"temperature,omitempty"`
	Battery     *int64             `json:"battery,omitempty"`
	Load        *int64             `json:"load,omitempty"`
}

// store appends a sample to the file of its day and removes the oldest day.
func store(directory string, now sample) error {
	directory = filepath.Join(directory, historyDirectory)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(now)
	if err != nil {
		return err
	}
	day := time.Unix(now.Time, 0).UTC()
	// #nosec G304 -- a name made of a date in a private directory
	file, err := os.OpenFile(filepath.Join(directory, day.Format(dayFormat)+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// A line that a power loss cut must not spoil the next one, so each begins with a
	// line end.
	_, err = file.Write(append([]byte("\n"), raw...))
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	days, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	oldest := day.AddDate(0, 0, -keepDays).Format(dayFormat)
	for _, entry := range days {
		if entry.Name() < oldest {
			err = errors.Join(err, os.Remove(filepath.Join(directory, entry.Name())))
		}
	}
	return err
}

// Series is one line of a chart. A point is a time in Unix seconds and a value in
// tenths; times without a measurement have no point. Gobra cannot read a list with floats.
type Series struct {
	Name   string     `json:"name"`
	Points [][2]int64 `json:"points"`
}

// Chart is one chart of the page.
type Chart struct {
	ID     string   `json:"id"`
	Series []Series `json:"series"`
}

// bucket sums up the samples between two points of a line.
type bucket struct {
	sum, highest float64
	count        int
}

type lines map[string][]bucket

func (l lines) add(name string, index, size int, value float64) {
	if l[name] == nil {
		l[name] = make([]bucket, size)
	}
	at := &l[name][index]
	at.sum, at.count, at.highest = at.sum+value, at.count+1, max(at.highest, value)
}

// series returns the lines with the highest values, sorted by name: a line then keeps
// its color when only the values change.
func (l lines) series(start, step int64, value func(bucket) float64) []Series {
	highest := func(name string) float64 {
		return slices.MaxFunc(l[name], func(x, y bucket) int { return int(math.Copysign(1, x.highest-y.highest)) }).highest
	}
	names := slices.Sorted(maps.Keys(l))
	slices.SortStableFunc(names, func(x, y string) int {
		switch a, b := highest(x), highest(y); {
		case a > b:
			return -1
		case a < b:
			return 1
		}
		return 0
	})
	names = names[:min(len(names), maxLines)]
	slices.Sort(names)
	result := make([]Series, 0, len(names))
	for _, name := range names {
		series := Series{Name: name, Points: [][2]int64{}}
		for index, at := range l[name] {
			if at.count > 0 {
				series.Points = append(series.Points, [2]int64{start + int64(index+1)*step, int64(math.Round(value(at) * 10))})
			}
		}
		result = append(result, series)
	}
	return result
}

// Charts reads the history from start to end. A point stands for the step before it:
// the mean of the processor, the memory and the UPS, and the peak of the others. Only a
// NAS that measured a UPS has a chart of it.
func Charts(directory string, start, end, step int64) ([]Chart, error) {
	size := int((end - start) / step)
	cpu, memory, space, temperature, ups := lines{}, lines{}, lines{}, lines{}, lines{}
	for day := time.Unix(start, 0).UTC().Truncate(24 * time.Hour); day.Unix() < end; day = day.AddDate(0, 0, 1) {
		// #nosec G304 -- a name made of a date in a private directory
		file, err := os.Open(filepath.Join(directory, historyDirectory, day.Format(dayFormat)+".jsonl"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			var at sample
			if json.Unmarshal(scanner.Bytes(), &at) != nil || at.Time < start || at.Time >= end {
				continue
			}
			index := int((at.Time - start) / step)
			if at.CPU != nil {
				cpu.add("", index, size, *at.CPU)
			}
			if at.Memory != nil {
				memory.add("", index, size, *at.Memory)
			}
			if at.Battery != nil {
				ups.add("Battery charge", index, size, float64(*at.Battery))
			}
			if at.Load != nil {
				ups.add("Load", index, size, float64(*at.Load))
			}
			for path, value := range at.Space {
				space.add(path, index, size, value)
			}
			for disk, value := range at.Temperature {
				temperature.add(disk, index, size, value)
			}
		}
		if err := errors.Join(scanner.Err(), file.Close()); err != nil {
			return nil, err
		}
	}
	mean := func(b bucket) float64 { return b.sum / float64(b.count) }
	peak := func(b bucket) float64 { return b.highest }
	charts := []Chart{
		{"cpu", cpu.series(start, step, mean)}, {"memory", memory.series(start, step, mean)},
		{"space", space.series(start, step, peak)}, {"temperature", temperature.series(start, step, peak)},
	}
	if len(ups) > 0 {
		charts = append(charts, Chart{"ups", ups.series(start, step, mean)})
	}
	return charts, nil
}

// one makes a single line of a text from the host.
func one(text string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, text)
}
