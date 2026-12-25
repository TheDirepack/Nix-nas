package storage

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Mountpoint is where the backend mounts the volume.
func (b Backend) Mountpoint(volume string) (string, error) {
	return b.answer("zfs", "get", "-H", "-o", "value", "mountpoint", volume)
}

// CreateSnapshot makes a read-only copy of the volume as it is now.
func (b Backend) CreateSnapshot(volume, name string) error {
	_, err := b.answer("zfs", "snapshot", volume+"@"+name)
	return err
}

// Snapshots lists the snapshots of exactly this volume as volume@name.
func (b Backend) Snapshots(volume string) ([]string, error) {
	out, err := b.answer("zfs", "list", "-H", "-o", "name", "-t", "snapshot", "-d", "1", volume)
	if err != nil || out == "" {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}

// Snapshot is a read-only copy of a volume.
type Snapshot struct {
	Name    string
	Created time.Time
}

// NewestSnapshots lists the snapshots of exactly this volume, the newest first.
func (b Backend) NewestSnapshots(volume string) ([]Snapshot, error) {
	out, err := b.answer("zfs", "list", "-H", "-p", "-o", "creation,name", "-S", "creation", "-t", "snapshot", "-d", "1", volume)
	if err != nil {
		return nil, err
	}
	var found []Snapshot
	for line := range strings.Lines(out) {
		created, name, split := strings.Cut(strings.TrimSuffix(line, "\n"), "\t"+volume+"@")
		seconds, err := strconv.ParseInt(created, 10, 64)
		if !split || err != nil {
			return nil, fmt.Errorf("%w: %q", ErrAnswer, line)
		}
		found = append(found, Snapshot{Name: name, Created: time.Unix(seconds, 0)})
	}
	return found, nil
}

// DestroySnapshot removes one snapshot. A snapshot that is already gone is a
// success; one with a hold or a clone is refused.
func (b Backend) DestroySnapshot(volume, name string) error {
	reference := volume + "@" + name
	_, err := b.answer("zfs", "destroy", reference)
	if err == nil {
		return nil
	}
	probe, probeErr := b.run("zfs", "list", reference)
	if probeErr != nil {
		return fmt.Errorf("%s: %w; absence probe failed: %w", reference, err, probeErr)
	}
	if probe.Code == 0 {
		return fmt.Errorf("%s: %w", reference, err)
	}
	detail := strings.ToLower(probe.Stderr)
	for _, absent := range []string{"does not exist", "no such", "not found", "no dataset"} {
		if strings.Contains(detail, absent) {
			return nil
		}
	}
	return fmt.Errorf("%s: %w; absence probe failed: exit status %d: %s", reference, err, probe.Code, strings.TrimSpace(probe.Stderr))
}

// SnapshotPath is where the files of a snapshot appear below the mount point of
// the volume.
func SnapshotPath(mountpoint, name string) string {
	return filepath.Join(mountpoint, ".zfs", "snapshot", name)
}
