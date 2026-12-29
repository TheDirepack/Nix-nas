package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// VolumePresent reports whether the Btrfs subvolume exists in its pool.
func (b btrfs) VolumePresent(volume string) (bool, error) {
	pool, rel := splitVolume(volume)
	if pool == "" || rel == "" {
		return false, nil
	}
	_, m, err := b.mountForPool(pool)
	if err != nil {
		// Pool not mounted; check if pool isn't present.
		present, perr := b.PoolPresent(pool)
		if perr != nil || !present {
			return false, perr
		}
		return false, nil
	}
	if mountSubvol(m.Options) == rel {
		return true, nil
	}
	subvols, err := b.listSubvolumes(m.Target)
	if err != nil {
		return false, err
	}
	return slices.Contains(subvols, rel), nil
}

// VolumeEncryption reports the LUKS2 cipher backing the Btrfs pool, or "" for plain Btrfs.
func (b btrfs) VolumeEncryption(volume string) (string, error) {
	pool, _ := splitVolume(volume)
	list, err := b.showFilesystems(pool)
	if err != nil {
		return "", err
	}
	if len(list) == 0 {
		// Check if locked LUKS2 devices exist for this pool.
		res, err := b.run(b.blkidBin(), "-o", "export")
		if err != nil {
			return "", err
		}
		if res.Code == 0 {
			for _, e := range ParseBlkidExport(res.Stdout) {
				if e.Type == "crypto_LUKS" && e.Label == pool {
					return "aes-xts-plain64", nil
				}
			}
		}
		return "", nil
	}
	for _, dev := range list[0].Devices {
		if cipher, ok := b.luksCipher(dev.Path); ok {
			return cipher, nil
		}
	}
	return "", nil
}

// VolumeState reports whether the Btrfs volume is mounted or locked behind closed LUKS2 devices.
func (b btrfs) VolumeState(volume string) (VolumeState, error) {
	pool, rel := splitVolume(volume)
	mounts, err := b.mounts()
	if err != nil {
		return VolumeState{}, err
	}
	for _, m := range mounts {
		if mountSubvol(m.Options) == rel {
			return VolumeState{Mounted: true}, nil
		}
	}
	// Not mounted: check if closed LUKS2 members exist for this pool.
	res, err := b.run(b.blkidBin(), "-o", "export")
	if err == nil && res.Code == 0 {
		for _, e := range ParseBlkidExport(res.Stdout) {
			if e.Type == "crypto_LUKS" && e.Label == pool {
				return VolumeState{Mounted: false, Locked: true}, nil
			}
		}
	}
	return VolumeState{}, nil
}

// VolumeSettings returns Btrfs volume settings (none required beyond mount options).
func (b btrfs) VolumeSettings(string) ([]string, error) { return nil, nil }

// ListVolumes verifies that Btrfs filesystems can be queried.
func (b btrfs) ListVolumes() error {
	_, err := b.showFilesystems("")
	return err
}

func (b btrfs) listSubvolumes(mountpoint string) ([]string, error) {
	res, err := b.run(b.btrfsBin(), "--format", "json", "subvolume", "list", mountpoint)
	if err != nil {
		return nil, err
	}
	if res.Code == 0 {
		var doc struct {
			List []struct {
				Path string `json:"path"`
			} `json:"subvolume-list"`
		}
		if json.Unmarshal([]byte(res.Stdout), &doc) == nil {
			paths := make([]string, 0, len(doc.List))
			for _, item := range doc.List {
				if item.Path != "" {
					paths = append(paths, item.Path)
				}
			}
			return paths, nil
		}
	}
	out, err := b.answer(b.btrfsBin(), "subvolume", "list", mountpoint)
	if err != nil {
		return nil, err
	}
	var paths []string
	for line := range strings.Lines(out) {
		if _, after, ok := strings.Cut(line, " path "); ok {
			paths = append(paths, strings.TrimSpace(after))
		}
	}
	return paths, nil
}

// Children lists subvolumes below volume, excluding .snapshots.
func (b btrfs) Children(volume string) ([]string, error) {
	pool, rel := splitVolume(volume)
	_, m, err := b.mountForPool(pool)
	if err != nil {
		return nil, err
	}
	subvols, err := b.listSubvolumes(m.Target)
	if err != nil {
		return nil, err
	}
	prefix := rel + "/"
	var children []string
	for _, sv := range subvols {
		if !strings.HasPrefix(sv, prefix) {
			continue
		}
		rest := strings.TrimPrefix(sv, prefix)
		if rest == ".snapshots" || strings.HasPrefix(rest, ".snapshots/") {
			continue
		}
		children = append(children, pool+"/"+sv)
	}
	slices.Sort(children)
	return children, nil
}

// Space returns usable used and free bytes for the Btrfs volume.
func (b btrfs) Space(volume string) (Space, error) {
	pool, _ := splitVolume(volume)
	_, m, err := b.mountForPool(pool)
	if err != nil {
		return Space{}, err
	}
	return b.usageBytes(m.Target)
}

// Mountpoint returns the mountpoint of the Btrfs volume.
func (b btrfs) Mountpoint(volume string) (string, error) {
	pool, rel := splitVolume(volume)
	mounts, err := b.mounts()
	if err != nil {
		return "", err
	}
	for _, m := range mounts {
		if mountSubvol(m.Options) == rel {
			return m.Target, nil
		}
	}
	_, m, err := b.mountForPool(pool)
	if err != nil {
		return "", err
	}
	if mountSubvol(m.Options) == rel {
		return m.Target, nil
	}
	return filepath.Join(m.Target, strings.TrimPrefix(rel, mountSubvol(m.Options)+"/")), nil
}

// CheckMount verifies that volume is mounted as btrfs at want.Mountpoint with
// the expected subvolume and encryption state.
func (b btrfs) CheckMount(volume string, want Mounted) error {
	pool, rel := splitVolume(volume)
	if pool == "" || rel == "" {
		return fmt.Errorf("invalid Btrfs volume %q", volume)
	}
	res, err := b.run(b.findmntBin(), "-n", "-r", "-o", "FSTYPE,SOURCE,OPTIONS", "--mountpoint", want.Mountpoint)
	if err != nil {
		return err
	}
	if res.Code != 0 {
		return fmt.Errorf("%s is not mounted", want.Mountpoint)
	}
	fields := strings.Fields(strings.TrimSpace(res.Stdout))
	if len(fields) < 3 {
		return fmt.Errorf("%w: findmnt returned %q", ErrAnswer, res.Stdout)
	}
	fstype, options := fields[0], fields[2]
	if fstype != "btrfs" {
		return fmt.Errorf("%s is mounted as %s, expected btrfs", want.Mountpoint, fstype)
	}
	if got := mountSubvol(options); got != rel {
		return fmt.Errorf("%s mounts Btrfs subvolume %q, expected %q", want.Mountpoint, got, rel)
	}
	fsList, err := b.showFilesystems(pool)
	if err != nil {
		return err
	}
	if len(fsList) == 0 {
		return fmt.Errorf("btrfs pool %s is not present", pool)
	}
	encryptedCount := 0
	for _, dev := range fsList[0].Devices {
		if _, ok := b.luksCipher(dev.Path); ok {
			encryptedCount++
		}
	}
	isEncrypted := encryptedCount > 0
	if isEncrypted && encryptedCount != len(fsList[0].Devices) {
		return fmt.Errorf("btrfs pool %s mixes encrypted and unencrypted devices", pool)
	}
	if want.Encrypted != nil && isEncrypted != *want.Encrypted {
		if *want.Encrypted {
			return fmt.Errorf("%s is unencrypted, but setup reviewed encrypted storage", volume)
		}
		return fmt.Errorf("%s is encrypted, but setup reviewed unencrypted storage", volume)
	}
	if isEncrypted && want.StagedFingerprint != nil {
		if _, err := want.StagedFingerprint(); err != nil {
			return fmt.Errorf("staged storage key check failed: %w", err)
		}
	}
	return nil
}

// CreateVolume creates a Btrfs subvolume at mountpoint.
func (b btrfs) CreateVolume(_ string, mountpoint string, _ []string) error {
	if err := os.MkdirAll(filepath.Dir(mountpoint), 0o755); err != nil { // #nosec G301 -- parent directory for subvolume
		return err
	}
	_, err := b.answer(b.btrfsBin(), "subvolume", "create", mountpoint)
	return err
}

// DestroyVolume removes a Btrfs subvolume and its snapshots.
func (b btrfs) DestroyVolume(volume string) error {
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return err
	}
	_, err = b.answer(b.btrfsBin(), "subvolume", "delete", mp)
	return err
}

// SnapshotPath is where a read-only Btrfs snapshot appears below mountpoint.
func (b btrfs) SnapshotPath(mountpoint, name string) string {
	return filepath.Join(mountpoint, ".snapshots", name)
}

func (b btrfs) ensureSnapshotsDir(mountpoint string) (string, error) {
	dir := filepath.Join(mountpoint, ".snapshots")
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return dir, nil
	}
	if _, err := b.answer(b.btrfsBin(), "subvolume", "create", dir); err != nil {
		return "", err
	}
	_ = os.Chmod(dir, 0o755) // #nosec G302 -- snapshots directory must be traversable by unprivileged old-versions reader
	return dir, nil
}

// CreateSnapshot makes a read-only Btrfs snapshot of volume at <mountpoint>/.snapshots/<name>.
func (b btrfs) CreateSnapshot(volume, name string) error {
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return err
	}
	dir, err := b.ensureSnapshotsDir(mp)
	if err != nil {
		return err
	}
	_, err = b.answer(b.btrfsBin(), "subvolume", "snapshot", "-r", mp, filepath.Join(dir, name))
	return err
}

// CreateSnapshots snapshots volume and every child subvolume below it.
func (b btrfs) CreateSnapshots(volume, name string) error {
	if err := b.CreateSnapshot(volume, name); err != nil {
		return err
	}
	children, err := b.Children(volume)
	if err != nil {
		return err
	}
	for _, child := range children {
		if err := b.CreateSnapshot(child, name); err != nil {
			return err
		}
	}
	return nil
}

// Snapshots lists the snapshots of volume as volume@name.
func (b btrfs) Snapshots(volume string) ([]string, error) {
	list, err := b.NewestSnapshots(volume)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(list))
	for _, snap := range list {
		names = append(names, volume+"@"+snap.Name)
	}
	slices.Sort(names)
	return names, nil
}

// NewestSnapshots lists the snapshots of volume from <mountpoint>/.snapshots, newest first.
// Reading directory entries directly works both as root and unprivileged (e.g. nas-old-versions).
func (b btrfs) NewestSnapshots(volume string) ([]Snapshot, error) {
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(mp, ".snapshots"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Snapshot{Name: e.Name(), Created: info.ModTime().UTC()})
	}
	slices.SortFunc(out, func(a, c Snapshot) int {
		if c.Created.After(a.Created) {
			return 1
		}
		if a.Created.After(c.Created) {
			return -1
		}
		return strings.Compare(c.Name, a.Name)
	})
	return out, nil
}

// DestroySnapshot deletes one read-only snapshot subvolume.
func (b btrfs) DestroySnapshot(volume, name string) error {
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return err
	}
	target := b.SnapshotPath(mp, name)
	if _, err := os.Stat(target); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_, err = b.answer(b.btrfsBin(), "subvolume", "delete", target)
	return err
}

// Clone creates a writable Btrfs subvolume snapshot from a snapshot.
func (b btrfs) Clone(volume, name, _, mountpoint string, _ []string) error {
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(mountpoint), 0o755); err != nil { // #nosec G301 -- parent directory for clone
		return err
	}
	_, err = b.answer(b.btrfsBin(), "subvolume", "snapshot", b.SnapshotPath(mp, name), mountpoint)
	return err
}

// ClonedFrom reports false on Btrfs because writable snapshots are independent subvolumes.
func (b btrfs) ClonedFrom(string, string) (bool, error) { return false, nil }

// Promote is a no-op on Btrfs because subvolume snapshots are already independent.
func (b btrfs) Promote(string) error { return nil }

// TakeDueSnapshots, CheckSnapshots, and Replicate are completed in Commit 3.
func (b btrfs) TakeDueSnapshots(volume string) error {
	name := "autosnap_" + time.Now().UTC().Format("2006-01-02_15:04:05") + "_hourly"
	return b.CreateSnapshots(volume, name)
}

func (b btrfs) CheckSnapshots(volume string) (Report, error) {
	snaps, err := b.NewestSnapshots(volume)
	if err != nil {
		return Report{}, err
	}
	if len(snaps) == 0 {
		return Report{Problems: []string{"No snapshots exist for " + volume}}, nil
	}
	return Report{Summary: fmt.Sprintf("Newest snapshot of %s is %s.", volume, snaps[0].Name)}, nil
}

func (b btrfs) Replicate(volume, target string) error {
	return fmt.Errorf("replication for Btrfs volume %s to %s is not configured yet", volume, target)
}
