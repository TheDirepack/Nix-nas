package storage

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// VolumePresent reports whether the volume exists in an imported pool.
func (z zfs) VolumePresent(volume string) (bool, error) { return z.listed("zfs", volume) }

// VolumeEncryption is the cipher of the volume, or empty for a plain one.
func (z zfs) VolumeEncryption(volume string) (string, error) {
	cipher, err := z.answer("zfs", "get", "-H", "-o", "value", "encryption", volume)
	if cipher == "off" {
		cipher = ""
	}
	return cipher, err
}

// VolumeState reads the state of the volume.
func (z zfs) VolumeState(volume string) (VolumeState, error) {
	out, err := z.answer("zfs", "get", "-H", "-o", "value", "mounted,keystatus", volume)
	if err != nil {
		return VolumeState{}, err
	}
	values := strings.Fields(out)
	if len(values) != 2 {
		return VolumeState{}, fmt.Errorf("%w: %q", ErrAnswer, out)
	}
	return VolumeState{Mounted: values[0] == "yes", Locked: values[1] == "unavailable"}, nil
}

// Space reads the space of the volume in bytes.
func (z zfs) Space(volume string) (Space, error) {
	out, err := z.answer("zfs", "get", "-H", "-p", "-o", "value", "used,available", volume)
	if err != nil {
		return Space{}, err
	}
	var space Space
	if _, err := fmt.Sscan(out, &space.Used, &space.Free); err != nil {
		return Space{}, fmt.Errorf("%w: %q", ErrAnswer, out)
	}
	return space, nil
}

// VolumeSettings returns what the administrator set on the volume itself, as
// property=value, so that a new volume can behave the same.
func (z zfs) VolumeSettings(volume string) ([]string, error) {
	out, err := z.answer("zfs", "get", "-H", "-p", "-s", "local", "-o", "property,value",
		"recordsize,compression,atime,acltype,xattr,logbias,sync,quota,refquota", volume)
	if err != nil {
		return nil, err
	}
	var settings []string
	for line := range strings.Lines(out) {
		property, value, found := strings.Cut(strings.TrimSpace(line), "\t")
		if !found {
			return nil, fmt.Errorf("%w: %q", ErrAnswer, line)
		}
		settings = append(settings, property+"="+value)
	}
	return settings, nil
}

// CreateVolume makes a volume that is mounted at the path.
func (z zfs) CreateVolume(volume, mountpoint string, settings []string) error {
	command := []string{"zfs", "create"}
	for _, setting := range slices.Concat([]string{"mountpoint=" + mountpoint}, settings) {
		command = append(command, "-o", setting)
	}
	_, err := z.answer(append(command, volume)...)
	return err
}

// DestroyVolume removes a volume with its snapshots. One with a clone is
// refused.
func (z zfs) DestroyVolume(volume string) error {
	_, err := z.answer("zfs", "destroy", "-r", volume)
	return err
}

func (z zfs) DestroyVolumeOnly(volume string) error {
	_, err := z.answer("zfs", "destroy", volume)
	return err
}

// Clone makes a volume that starts with the content of a snapshot. Both share
// their blocks until one of them changes.
func (z zfs) Clone(volume, name, clone, mountpoint string, settings []string) error {
	command := []string{"zfs", "clone"}
	for _, setting := range slices.Concat([]string{"mountpoint=" + mountpoint}, settings) {
		command = append(command, "-o", setting)
	}
	_, err := z.answer(append(command, volume+"@"+name, clone)...)
	return err
}

// ClonedFrom reports whether the volume needs a snapshot of the other one.
func (z zfs) ClonedFrom(clone, volume string) (bool, error) {
	origin, err := z.answer("zfs", "get", "-H", "-o", "value", "origin", clone)
	return strings.HasPrefix(origin, volume+"@"), err
}

// Promote moves the shared snapshots to the clone, which then needs its origin
// no more.
func (z zfs) Promote(clone string) error {
	_, err := z.answer("zfs", "promote", clone)
	return err
}

// Children lists the volumes below the volume.
func (z zfs) Children(volume string) ([]string, error) {
	out, err := z.answer("zfs", "list", "-H", "-o", "name", "-t", "filesystem,volume", "-r", volume)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(strings.Fields(out), func(name string) bool { return name == volume }), nil
}

// Mountpoint is where the backend mounts the volume.
func (z zfs) Mountpoint(volume string) (string, error) {
	return z.answer("zfs", "get", "-H", "-o", "value", "mountpoint", volume)
}

// CreateSnapshot makes a read-only copy of the volume as it is now.
func (z zfs) CreateSnapshot(volume, name string) error {
	_, err := z.answer("zfs", "snapshot", volume+"@"+name)
	return err
}

// Snapshots lists the snapshots of exactly this volume as volume@name.
func (z zfs) Snapshots(volume string) ([]string, error) {
	out, err := z.answer("zfs", "list", "-H", "-o", "name", "-t", "snapshot", "-d", "1", volume)
	if err != nil || out == "" {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}

// NewestSnapshots lists the snapshots of exactly this volume, the newest first.
func (z zfs) NewestSnapshots(volume string) ([]Snapshot, error) {
	out, err := z.answer("zfs", "list", "-H", "-p", "-o", "creation,name", "-S", "creation", "-t", "snapshot", "-d", "1", volume)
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
func (z zfs) DestroySnapshot(volume, name string) error {
	reference := volume + "@" + name
	_, err := z.answer("zfs", "destroy", reference)
	if err == nil {
		return nil
	}
	probe, probeErr := z.run("zfs", "list", reference)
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

// SnapshotPath is in the hidden directory that every dataset has.
func (z zfs) SnapshotPath(mountpoint, name string) string {
	return filepath.Join(mountpoint, ".zfs", "snapshot", name)
}
