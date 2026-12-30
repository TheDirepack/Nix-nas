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

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// VolumePresent reports whether the Btrfs subvolume exists in its pool.
func (b btrfs) VolumePresent(volume string) (bool, error) {
	pool, subvolume := splitVolume(volume)
	if pool == "" || subvolume == "" {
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
	if mountSubvol(m.Options) == subvolume {
		return true, nil
	}
	subvols, err := b.listSubvolumes(m.Target)
	if err != nil {
		return false, err
	}
	return slices.Contains(subvols, subvolume), nil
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
	pool, subvolume := splitVolume(volume)
	mounts, err := b.mounts()
	if err != nil {
		return VolumeState{}, err
	}
	for _, m := range mounts {
		if mountSubvol(m.Options) == subvolume {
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
	pool, subvolume := splitVolume(volume)
	_, m, err := b.mountForPool(pool)
	if err != nil {
		return nil, err
	}
	subvols, err := b.listSubvolumes(m.Target)
	if err != nil {
		return nil, err
	}
	prefix := subvolume + "/"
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
	pool, subvolume := splitVolume(volume)
	mounts, err := b.mounts()
	if err != nil {
		return "", err
	}
	for _, m := range mounts {
		if mountSubvol(m.Options) == subvolume {
			return m.Target, nil
		}
	}
	_, m, err := b.mountForPool(pool)
	if err != nil {
		return "", err
	}
	if mountSubvol(m.Options) == subvolume {
		return m.Target, nil
	}
	return filepath.Join(m.Target, strings.TrimPrefix(subvolume, mountSubvol(m.Options)+"/")), nil
}

// CheckMount verifies that volume is mounted as btrfs at want.Mountpoint with
// the expected subvolume and encryption state.
func (b btrfs) CheckMount(volume string, want Mounted) error {
	pool, subvolume := splitVolume(volume)
	if pool == "" || subvolume == "" {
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
	if got := mountSubvol(options); got != subvolume {
		return fmt.Errorf("%s mounts Btrfs subvolume %q, expected %q", want.Mountpoint, got, subvolume)
	}
	fsList, err := b.showFilesystems(pool)
	if err != nil {
		return err
	}
	if len(fsList) == 0 {
		return fmt.Errorf("btrfs pool %s is not present", pool)
	}
	var present, encryptedCount int
	for _, dev := range fsList[0].Devices {
		if dev.Path == "" || dev.Path == "MISSING" {
			continue
		}
		present++
		if _, ok := b.luksCipher(dev.Path); ok {
			encryptedCount++
		}
	}
	if present == 0 {
		return fmt.Errorf("btrfs pool %s has no present devices", pool)
	}
	isEncrypted := encryptedCount > 0
	if isEncrypted && encryptedCount != present {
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

func (b btrfs) DestroyVolumeOnly(volume string) error {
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
// When volume is already a mountpoint path (starting with "/" and not "/dev/"), it is read directly.
func (b btrfs) NewestSnapshots(volume string) ([]Snapshot, error) {
	var mp string
	if strings.HasPrefix(volume, "/") && !strings.HasPrefix(volume, "/dev/") {
		mp = volume
	} else {
		var err error
		mp, err = b.Mountpoint(volume)
		if err != nil {
			return nil, err
		}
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

type snapshotCadence struct {
	name     string
	interval time.Duration
	keep     int
	crit     time.Duration
}

// btrfsCadences matches the Sanoid retention and monitoring thresholds used for ZFS.
var btrfsCadences = []snapshotCadence{
	{name: "hourly", interval: time.Hour, keep: 24, crit: 4 * time.Hour},
	{name: "daily", interval: 24 * time.Hour, keep: 14, crit: 36 * time.Hour},
	{name: "weekly", interval: 7 * 24 * time.Hour, keep: 8, crit: 12 * 24 * time.Hour},
	{name: "monthly", interval: 30 * 24 * time.Hour, keep: 12, crit: 45 * 24 * time.Hour},
	{name: "yearly", interval: 365 * 24 * time.Hour, keep: 3, crit: 500 * 24 * time.Hour},
}

const autosnapTimeLayout = "2006-01-02_15:04:05"

// parseAutosnap parses "autosnap_YYYY-MM-DD_HH:MM:SS_<cadence>" without regex.
func parseAutosnap(name string) (cadence string, ts time.Time, ok bool) {
	rest, hasPrefix := strings.CutPrefix(name, "autosnap_")
	if !hasPrefix {
		return "", time.Time{}, false
	}
	sep := strings.LastIndexByte(rest, '_')
	if sep <= 0 || sep+1 >= len(rest) {
		return "", time.Time{}, false
	}
	parsed, err := time.ParseInLocation(autosnapTimeLayout, rest[:sep], time.UTC)
	if err != nil {
		return "", time.Time{}, false
	}
	return rest[sep+1:], parsed, true
}

func (b btrfs) takeDueForVolume(volume string, now time.Time) error {
	snaps, err := b.NewestSnapshots(volume)
	if err != nil {
		return err
	}
	byCadence := map[string][]Snapshot{}
	for _, snap := range snaps {
		cadence, ts, ok := parseAutosnap(snap.Name)
		if !ok {
			continue
		}
		byCadence[cadence] = append(byCadence[cadence], Snapshot{Name: snap.Name, Created: ts})
	}
	for _, c := range btrfsCadences {
		list := byCadence[c.name]
		slices.SortFunc(list, func(a, d Snapshot) int {
			if d.Created.After(a.Created) {
				return 1
			}
			if a.Created.After(d.Created) {
				return -1
			}
			return strings.Compare(d.Name, a.Name)
		})
		if len(list) == 0 || now.Sub(list[0].Created) >= c.interval {
			name := "autosnap_" + now.Format(autosnapTimeLayout) + "_" + c.name
			if err := b.CreateSnapshot(volume, name); err != nil {
				return err
			}
			list = append([]Snapshot{{Name: name, Created: now}}, list...)
		}
		for _, expired := range list[min(len(list), c.keep):] {
			if err := b.DestroySnapshot(volume, expired.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// TakeDueSnapshots takes due scheduled snapshots for volume and every child
// subvolume, then prunes expired autosnap_* snapshots while leaving manual,
// backup, and replication snapshots untouched.
func (b btrfs) TakeDueSnapshots(volume string) error {
	now := b.now()
	if err := b.takeDueForVolume(volume, now); err != nil {
		return err
	}
	children, err := b.Children(volume)
	if err != nil {
		return err
	}
	for _, child := range children {
		if err := b.takeDueForVolume(child, now); err != nil {
			return err
		}
	}
	return nil
}

// CheckSnapshots verifies that scheduled snapshots for volume exist and are
// within the critical freshness thresholds for every cadence.
func (b btrfs) CheckSnapshots(volume string) (Report, error) {
	snaps, err := b.NewestSnapshots(volume)
	if err != nil {
		return Report{}, err
	}
	now := b.now()
	newestByCadence := map[string]Snapshot{}
	for _, snap := range snaps {
		cadence, ts, ok := parseAutosnap(snap.Name)
		if !ok {
			continue
		}
		cur, seen := newestByCadence[cadence]
		if !seen || ts.After(cur.Created) {
			newestByCadence[cadence] = Snapshot{Name: snap.Name, Created: ts}
		}
	}
	var problems []string
	var newestOverall Snapshot
	for _, c := range btrfsCadences {
		latest, ok := newestByCadence[c.name]
		if !ok {
			problems = append(problems, fmt.Sprintf("No %s scheduled snapshot exists for %s", c.name, volume))
			continue
		}
		if latest.Created.After(newestOverall.Created) {
			newestOverall = latest
		}
		if age := now.Sub(latest.Created); age > c.crit {
			problems = append(problems, fmt.Sprintf("Newest %s snapshot of %s (%s) is %s old (limit %s)",
				c.name, volume, latest.Name, age.Truncate(time.Minute), c.crit))
		}
	}
	if len(problems) > 0 {
		return Report{Problems: problems}, nil
	}
	return Report{Summary: fmt.Sprintf("Scheduled snapshots of %s are current (newest %s).", volume, newestOverall.Name)}, nil
}

// Replicate streams a read-only Btrfs snapshot (incremental when a common
// sync-* parent exists on target) via btrfs send | btrfs receive (local or over SSH).
func (b btrfs) Replicate(volume, target string) error {
	if target == "" || strings.HasPrefix(target, "-") || strings.ContainsAny(target, " \t\n") {
		return errors.New("the replication target is not a place")
	}
	pool, _ := splitVolume(volume)
	if pool != "" && storageplanrule.InPool(target, pool) {
		return fmt.Errorf("the replication target is in the pool %s of the NAS. A copy there is lost together with the data; choose another pool or another host", pool)
	}
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return err
	}
	var isRemote bool
	var host, remotePath string
	if h, p, ok := strings.Cut(target, ":"); ok && h != "" && !strings.HasPrefix(target, "/") {
		if strings.HasPrefix(h, "-") || !strings.HasPrefix(p, "/") {
			return fmt.Errorf("invalid remote Btrfs replication target %q", target)
		}
		isRemote, host, remotePath = true, h, p
	} else {
		cleanTarget := filepath.Clean(target)
		if !strings.HasPrefix(cleanTarget, "/") {
			return fmt.Errorf("local Btrfs replication target %q must be an absolute path", target)
		}
		cleanMP := filepath.Clean(mp)
		if cleanTarget == cleanMP || strings.HasPrefix(cleanTarget, cleanMP+"/") {
			return fmt.Errorf("the replication target %s is inside the pool mount %s; choose another filesystem or host", cleanTarget, cleanMP)
		}
		target = cleanTarget
	}

	existing, err := b.NewestSnapshots(volume)
	if err != nil {
		return err
	}
	remoteNames := map[string]bool{}
	if isRemote {
		if res, err := b.run(b.sshBin(), "--", host, "ls", "-1", "--", remotePath); err == nil && res.Code == 0 {
			for line := range strings.Lines(res.Stdout) {
				if name := strings.TrimSpace(line); strings.HasPrefix(name, "sync-") {
					remoteNames[name] = true
				}
			}
		}
	} else if entries, err := os.ReadDir(target); err == nil {
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), "sync-") {
				remoteNames[e.Name()] = true
			}
		}
	}

	var parentName string
	var oldSync []string
	for _, snap := range existing {
		if !strings.HasPrefix(snap.Name, "sync-") {
			continue
		}
		oldSync = append(oldSync, snap.Name)
		if parentName == "" && remoteNames[snap.Name] {
			parentName = snap.Name
		}
	}

	newName := "sync-" + b.now().Format("20060102T150405Z")
	if err := b.CreateSnapshot(volume, newName); err != nil {
		return err
	}
	sendArgv := []string{b.btrfsBin(), "send", "--proto", "0", "--compressed-data"}
	if parentName != "" {
		sendArgv = append(sendArgv, "-p", b.SnapshotPath(mp, parentName))
	}
	sendArgv = append(sendArgv, b.SnapshotPath(mp, newName))
	var recvArgv []string
	if isRemote {
		recvArgv = []string{b.sshBin(), "--", host, "btrfs", "receive", "--", remotePath}
	} else {
		recvArgv = []string{b.btrfsBin(), "receive", "--", target}
	}
	if err := b.streamPipe(sendArgv, recvArgv); err != nil {
		_ = b.DestroySnapshot(volume, newName)
		return err
	}
	for _, name := range oldSync {
		if name != newName {
			_ = b.DestroySnapshot(volume, name)
		}
	}
	return nil
}
