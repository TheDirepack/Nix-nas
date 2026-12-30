package storage

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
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
	subvols, err := b.listSubvolumes(m)
	if err != nil {
		return false, err
	}
	return slices.Contains(subvols, subvolume), nil
}

// lockedMember reports whether a closed LUKS2 device belongs to the pool.
func (b btrfs) lockedMember(pool string) (bool, error) {
	res, err := b.run(b.blkidBin(), "-o", "export")
	if err != nil {
		return false, err
	}
	// Exit status 2 says that no device has a known signature.
	if res.Code != 0 && res.Code != 2 {
		return false, fmt.Errorf("blkid: exit status %d: %s", res.Code, strings.TrimSpace(res.Stderr))
	}
	return slices.ContainsFunc(storageplanrule.ParseBlkid(res.Stdout), func(e storageplanrule.BlkidEntry) bool {
		return e.Type == "crypto_LUKS" && e.Label == pool
	}), nil
}

// VolumeEncryption reports the LUKS2 cipher backing the Btrfs pool, or "" for plain Btrfs.
func (b btrfs) VolumeEncryption(volume string) (string, error) {
	pool, _ := splitVolume(volume)
	list, err := b.showFilesystems(pool)
	if err != nil {
		return "", err
	}
	if len(list) == 0 {
		locked, err := b.lockedMember(pool)
		if err != nil || !locked {
			return "", err
		}
		return "aes-xts-plain64", nil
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
	mounts, err := b.poolMounts(pool)
	if err != nil {
		return VolumeState{}, err
	}
	if slices.ContainsFunc(mounts, func(m btrfsMount) bool { return mountSubvol(m.Options) == subvolume }) {
		return VolumeState{Mounted: true}, nil
	}
	locked, err := b.lockedMember(pool)
	return VolumeState{Locked: locked}, err
}

// VolumeSettings returns Btrfs volume settings (none required beyond mount options).
func (b btrfs) VolumeSettings(string) ([]string, error) { return nil, nil }

// ListVolumes verifies that Btrfs filesystems can be queried.
func (b btrfs) ListVolumes() error {
	_, err := b.showFilesystems("")
	return err
}

// listSubvolumes lists the subvolumes of a mounted filesystem by their path in
// the pool.
func (b btrfs) listSubvolumes(m btrfsMount) ([]string, error) {
	out, err := b.answer(b.btrfsBin(), "subvolume", "list", m.Target)
	if err != nil {
		return nil, err
	}
	return parseSubvolumeList(out, mountOption(m.Options, "subvolid"), mountSubvol(m.Options))
}

// parseSubvolumeList reads `btrfs subvolume list` of a mount. It prints what is
// below the mounted subvolume relative to it and everything else from the top
// of the pool, so only the parents tell apps/photos in nas from one beside it.
func parseSubvolumeList(output, mountedID, mounted string) ([]string, error) {
	if mountedID == "" {
		return nil, fmt.Errorf("%w: the mount does not name its subvolume", ErrAnswer)
	}
	type entry struct{ id, path string }
	var entries []entry
	parents := map[string]string{}
	for line := range strings.Lines(output) {
		head, name, found := strings.Cut(strings.TrimSuffix(line, "\n"), " path ")
		// ID 258 gen 11 top level 256 path apps/photos
		fields := strings.Fields(head)
		if !found || name == "" || len(fields) != 7 || fields[0] != "ID" || fields[5] != "level" {
			return nil, fmt.Errorf("%w: %q", ErrAnswer, line)
		}
		entries = append(entries, entry{fields[1], name})
		parents[fields[1]] = fields[6]
	}
	below := func(id string) bool {
		// The number of steps is limited in case the answer has a loop.
		for range entries {
			if id = parents[id]; id == mountedID {
				return true
			}
		}
		return false
	}
	paths := make([]string, 0, len(entries))
	for _, found := range entries {
		if below(found.id) {
			found.path = path.Join(mounted, found.path)
		}
		paths = append(paths, found.path)
	}
	return paths, nil
}

// inSnapshots reports whether a path below a volume is in a snapshot directory,
// that of the volume itself or of one below it.
func inSnapshots(below string) bool {
	return slices.Contains(strings.Split(below, "/"), snapshotsDir)
}

// below lists every subvolume below volume as volume names, those of snapshots
// included.
func (b btrfs) below(volume string) ([]string, error) {
	pool, _ := splitVolume(volume)
	_, m, err := b.mountForPool(pool)
	if err != nil {
		return nil, err
	}
	subvols, err := b.listSubvolumes(m)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, subvolume := range subvols {
		if name := pool + "/" + subvolume; strings.HasPrefix(name, volume+"/") {
			found = append(found, name)
		}
	}
	slices.Sort(found)
	return found, nil
}

// Children lists the subvolumes below volume without snapshots.
func (b btrfs) Children(volume string) ([]string, error) {
	found, err := b.below(volume)
	return slices.DeleteFunc(found, func(name string) bool {
		return inSnapshots(strings.TrimPrefix(name, volume+"/"))
	}), err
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

// Mountpoint returns the mountpoint of the Btrfs volume, or where it is below
// the mount that holds it.
func (b btrfs) Mountpoint(volume string) (string, error) {
	pool, subvolume := splitVolume(volume)
	mounts, err := b.poolMounts(pool)
	if err != nil {
		return "", err
	}
	found, longest := "", -1
	for _, m := range mounts {
		mounted := mountSubvol(m.Options)
		if mounted == subvolume {
			return m.Target, nil
		}
		below, holds := strings.CutPrefix(subvolume, mounted+"/")
		if mounted == "" {
			below, holds = subvolume, true
		}
		if holds && len(mounted) > longest {
			found, longest = filepath.Join(m.Target, below), len(mounted)
		}
	}
	if found == "" {
		return "", fmt.Errorf("no mount of the Btrfs pool %s holds %s", pool, volume)
	}
	return found, nil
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
	fstype, source, options := fields[0], fields[1], fields[2]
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
	if !fsList[0].backs(btrfsMount{Source: source}) {
		return fmt.Errorf("%s mounts %s, which is not in the Btrfs pool %s", want.Mountpoint, sourceDevice(source), pool)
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

// DestroyVolume removes a Btrfs subvolume and its snapshots. Btrfs keeps a
// subvolume that holds another one, so the snapshots go first. One that holds
// more than snapshots is refused before anything is deleted.
func (b btrfs) DestroyVolume(volume string) error {
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return err
	}
	found, err := b.below(volume)
	if err != nil {
		return err
	}
	for i, name := range found {
		found[i] = strings.TrimPrefix(name, volume+"/")
		if !inSnapshots(found[i]) {
			return fmt.Errorf("%s holds the subvolume %s, so it is not deleted", volume, name)
		}
	}
	// A subvolume sorts before those in it.
	for _, name := range slices.Backward(found) {
		if _, err := b.answer(b.btrfsBin(), "subvolume", "delete", filepath.Join(mp, name)); err != nil {
			return err
		}
	}
	_, err = b.answer(b.btrfsBin(), "subvolume", "delete", mp)
	return err
}

const snapshotsDir = ".snapshots"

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
	return filepath.Join(mountpoint, snapshotsDir, name)
}

func (b btrfs) ensureSnapshotsDir(mountpoint string) (string, error) {
	dir := filepath.Join(mountpoint, snapshotsDir)
	// An application can write to the volume. Do not follow a link that it left.
	info, err := os.Lstat(dir)
	if err == nil && !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory, so there is no place for snapshots", dir)
	}
	if err == nil {
		// A clone shows the subvolume of its origin as an empty directory with the
		// inode 2. Nothing can be created in it, but it can be removed.
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Ino != 2 {
			return dir, nil
		}
		if err := os.Remove(dir); err != nil {
			return "", err
		}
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
	entries, err := os.ReadDir(filepath.Join(mp, snapshotsDir))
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
	failures := []error{b.takeDueForVolume(volume, now)}
	children, err := b.Children(volume)
	failures = append(failures, err)
	// One volume with a problem must not leave the others without snapshots.
	for _, child := range children {
		if err := b.takeDueForVolume(child, now); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", child, err))
		}
	}
	return errors.Join(failures...)
}

// CheckSnapshots verifies that the scheduled snapshots of volume and of every
// subvolume below it exist and are within the freshness limit of each cadence.
func (b btrfs) CheckSnapshots(volume string) (Report, error) {
	now := b.now()
	newest, problems, err := b.checkSnapshots(volume, now, false)
	if err != nil {
		return Report{}, err
	}
	children, err := b.Children(volume)
	if err != nil {
		return Report{}, err
	}
	for _, child := range children {
		_, more, err := b.checkSnapshots(child, now, true)
		if err != nil {
			return Report{}, err
		}
		problems = append(problems, more...)
	}
	if len(problems) > 0 {
		return Report{Problems: problems}, nil
	}
	summary := fmt.Sprintf("Scheduled snapshots of %s are current (newest %s).", volume, newest)
	if len(children) != 0 {
		summary = fmt.Sprintf("Scheduled snapshots of %s and %d subvolume(s) below it are current (newest %s).", volume, len(children), newest)
	}
	return Report{Summary: summary}, nil
}

// checkSnapshots names the newest scheduled snapshot of exactly this volume and
// what is wrong. mayBeNew accepts missing snapshots of a volume that is so young
// that the schedule may not have reached it.
func (b btrfs) checkSnapshots(volume string, now time.Time, mayBeNew bool) (newest string, problems []string, err error) {
	snaps, err := b.NewestSnapshots(volume)
	if err != nil {
		return "", nil, err
	}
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
	var newestOverall Snapshot
	var absent []string
	for _, c := range btrfsCadences {
		latest, ok := newestByCadence[c.name]
		if !ok {
			absent = append(absent, fmt.Sprintf("No %s scheduled snapshot exists for %s", c.name, volume))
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
	if len(absent) != 0 && mayBeNew {
		created, err := b.created(volume)
		if err != nil {
			return "", nil, err
		}
		if now.Sub(created) <= btrfsCadences[0].crit {
			absent = nil
		}
	}
	return newestOverall.Name, append(absent, problems...), nil
}

// subvolumeFacts reads `btrfs subvolume show`, by the name before the colon.
func subvolumeFacts(output string) map[string]string {
	facts := map[string]string{}
	for line := range strings.Lines(output) {
		if name, value, found := strings.Cut(strings.TrimSpace(line), ":"); found {
			if value = strings.TrimSpace(value); value != "-" {
				facts[name] = value
			}
		}
	}
	return facts
}

// created reads when the subvolume was made.
func (b btrfs) created(volume string) (time.Time, error) {
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return time.Time{}, err
	}
	out, err := b.answer(b.btrfsBin(), "subvolume", "show", mp)
	if err != nil {
		return time.Time{}, err
	}
	at, err := time.Parse("2006-01-02 15:04:05 -0700", subvolumeFacts(out)["Creation time"])
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: no creation time of %s", ErrAnswer, volume)
	}
	return at, nil
}
