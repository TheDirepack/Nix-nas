package storage

import (
	"fmt"
	"slices"
	"strings"
)

// Space is what a volume and those below it use, and what they can still use.
type Space struct{ Used, Free uint64 }

// Space reads the space of the volume in bytes.
func (b Backend) Space(volume string) (Space, error) {
	out, err := b.answer("zfs", "get", "-H", "-p", "-o", "value", "used,available", volume)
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
func (b Backend) VolumeSettings(volume string) ([]string, error) {
	out, err := b.answer("zfs", "get", "-H", "-p", "-s", "local", "-o", "property,value",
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
func (b Backend) CreateVolume(volume, mountpoint string, settings []string) error {
	command := []string{"zfs", "create"}
	for _, setting := range slices.Concat([]string{"mountpoint=" + mountpoint}, settings) {
		command = append(command, "-o", setting)
	}
	_, err := b.answer(append(command, volume)...)
	return err
}

// DestroyVolume removes a volume with its snapshots. One with a clone is
// refused.
func (b Backend) DestroyVolume(volume string) error {
	_, err := b.answer("zfs", "destroy", "-r", volume)
	return err
}

// Clone makes a volume that starts with the content of a snapshot. Both share
// their blocks until one of them changes.
func (b Backend) Clone(volume, name, clone, mountpoint string, settings []string) error {
	command := []string{"zfs", "clone"}
	for _, setting := range slices.Concat([]string{"mountpoint=" + mountpoint}, settings) {
		command = append(command, "-o", setting)
	}
	_, err := b.answer(append(command, volume+"@"+name, clone)...)
	return err
}

// ClonedFrom reports whether the volume needs a snapshot of the other one.
func (b Backend) ClonedFrom(clone, volume string) (bool, error) {
	origin, err := b.answer("zfs", "get", "-H", "-o", "value", "origin", clone)
	return strings.HasPrefix(origin, volume+"@"), err
}

// Promote moves the shared snapshots to the clone, which then needs its origin
// no more.
func (b Backend) Promote(clone string) error {
	_, err := b.answer("zfs", "promote", clone)
	return err
}

// Children lists the volumes below the volume.
func (b Backend) Children(volume string) ([]string, error) {
	out, err := b.answer("zfs", "list", "-H", "-o", "name", "-t", "filesystem,volume", "-r", volume)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(strings.Fields(out), func(name string) bool { return name == volume }), nil
}
