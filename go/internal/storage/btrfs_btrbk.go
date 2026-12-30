package storage

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// btrbk takes, expires and copies the scheduled snapshots of the volume and of
// every subvolume below it, as Sanoid and Syncoid do for ZFS. Each run gets a
// configuration of its own, because applications add and remove subvolumes.

const (
	// scheduledPrefix starts the names of the scheduled snapshots, here and on the
	// target. A name goes on with the path below the volume, "@" for each "/",
	// and ends with a dot and the time. All copies share one directory.
	scheduledPrefix = "nas"
	btrbkTimeLayout = "20060102T150405-0700"
	// scheduledMaxAge is the age at which the hourly snapshot is a problem.
	scheduledMaxAge = 4 * time.Hour

	// The snapshots follow the policy of Sanoid in storage-tools.nix. The newest
	// one is always copied, also when the day has a copy already. The first one of
	// each day is kept on both sides, so there is always a base for a difference.
	btrbkPolicy = `timestamp_format long-iso
snapshot_preserve_min 2h
snapshot_preserve 24h 14d 8w 12m 3y
target_preserve_min latest
target_preserve 14d 8w 12m 3y
`
)

func (b btrfs) btrbkBin() string { return cmp.Or(b.programs.Btrbk, "btrbk") }

// btrbkWord reports whether btrbk takes the text as it is. One word that it does
// not understand makes it refuse the whole configuration.
func btrbkWord(text string) bool {
	return text != "" && strings.Trim(text, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@+-/") == ""
}

// scheduledName is the first part of the names of the snapshots of a subvolume.
func scheduledName(below string) string {
	if below == "" {
		return scheduledPrefix
	}
	return scheduledPrefix + "@" + strings.ReplaceAll(below, "/", "@")
}

// scheduledTime reads the time in the name of a scheduled snapshot.
func scheduledTime(name string) (time.Time, bool) {
	if !strings.HasPrefix(name, scheduledPrefix+".") && !strings.HasPrefix(name, scheduledPrefix+"@") {
		return time.Time{}, false
	}
	stamp := name[strings.LastIndexByte(name, '.')+1:]
	// A second snapshot in the same second gets "_1".
	stamp, _, _ = strings.Cut(stamp, "_")
	at, err := time.Parse(btrbkTimeLayout, stamp)
	return at, err == nil
}

// btrbkVolumes are the lines for the volume and every subvolume below it. The
// errors name those that btrbk cannot take; the others are still served.
func (b btrfs) btrbkVolumes(volume, target string) (string, error) {
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return "", err
	}
	children, err := b.Children(volume)
	if err != nil {
		return "", fmt.Errorf("list the subvolumes of %s: %w", volume, err)
	}
	if !btrbkWord(mp) {
		return "", fmt.Errorf("btrbk cannot read the path %s", mp)
	}
	var config strings.Builder
	fmt.Fprintf(&config, "volume %s\n", mp)
	var failures []error
	taken := map[string]bool{}
	for _, each := range append([]string{volume}, children...) {
		below := strings.TrimPrefix(strings.TrimPrefix(each, volume), "/")
		name := scheduledName(below)
		if below != "" && !btrbkWord(below) || taken[name] {
			failures = append(failures, fmt.Errorf("%s gets no scheduled snapshots, because its name has a space or another special character, or is too similar to another one", each))
			continue
		}
		taken[name] = true
		place, err := b.Mountpoint(each)
		if err == nil {
			_, err = b.ensureSnapshotsDir(place)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", each, err))
			continue
		}
		fmt.Fprintf(&config, "  subvolume %s\n    snapshot_dir %s\n    snapshot_name %s\n",
			cmp.Or(below, "."), path.Join(below, snapshotsDir), name)
		if target != "" {
			fmt.Fprintf(&config, "    target %s\n", target)
		}
	}
	return config.String(), errors.Join(failures...)
}

func (b btrfs) btrbk(config string, actions ...string) (err error) {
	file, err := os.CreateTemp("", "btrbk-*.conf")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.Remove(file.Name())) }()
	_, err = file.WriteString(config)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	for _, action := range actions {
		// It does everything that it can, and then says with its status what failed.
		if _, err := b.answer(b.btrbkBin(), "--config", file.Name(), "--quiet", action); err != nil {
			return err
		}
	}
	return nil
}

// TakeDueSnapshots takes a scheduled snapshot of the volume and of every
// subvolume below it, and removes the expired ones. btrbk never removes a
// snapshot with another name.
func (b btrfs) TakeDueSnapshots(volume string) error {
	volumes, failures := b.btrbkVolumes(volume, "")
	if volumes == "" {
		return failures
	}
	return errors.Join(b.btrbk(btrbkPolicy+volumes, "run"), failures)
}

// CheckSnapshots reports whether the newest scheduled snapshot of the volume and
// of every subvolume below it is young enough.
func (b btrfs) CheckSnapshots(volume string) (Report, error) {
	children, err := b.Children(volume)
	if err != nil {
		return Report{}, err
	}
	var problems []string
	var newest string
	for _, each := range append([]string{volume}, children...) {
		name, at, err := b.newestScheduled(each)
		if err != nil {
			return Report{}, err
		}
		if each == volume {
			newest = name
		}
		age := b.now().Sub(at)
		switch {
		case name != "" && age <= scheduledMaxAge:
		case name != "":
			problems = append(problems, fmt.Sprintf("Newest scheduled snapshot of %s (%s) is %s old (limit %s)", each, name, age.Truncate(time.Minute), scheduledMaxAge))
		default:
			// The schedule may not have reached a new subvolume yet.
			if each != volume {
				made, err := b.created(each)
				if err != nil {
					return Report{}, err
				}
				if b.now().Sub(made) <= scheduledMaxAge {
					continue
				}
			}
			problems = append(problems, "No scheduled snapshot exists for "+each)
		}
	}
	if len(problems) != 0 {
		return Report{Problems: problems}, nil
	}
	return Report{Summary: fmt.Sprintf("Scheduled snapshots of %s and %d subvolume(s) below it are current (newest %s).", volume, len(children), newest)}, nil
}

func (b btrfs) newestScheduled(volume string) (name string, at time.Time, err error) {
	snapshots, err := b.NewestSnapshots(volume)
	for _, snapshot := range snapshots {
		if taken, scheduled := scheduledTime(snapshot.Name); scheduled && taken.After(at) {
			name, at = snapshot.Name, taken
		}
	}
	return name, at, err
}

// replicaTarget is a directory of a mounted Btrfs filesystem that receives
// snapshots. host is empty for this machine.
type replicaTarget struct{ host, directory string }

// parseReplicaTarget reads /directory or [user@]host:/directory. The remote
// login shell sees the directory, so its characters are limited although
// shellQuote protects them too.
func parseReplicaTarget(target string) (replicaTarget, error) {
	if target == "" || strings.HasPrefix(target, "-") {
		return replicaTarget{}, errors.New("the replication target is not a place")
	}
	host, directory := "", target
	if name, place, found := strings.Cut(target, ":"); found && !strings.HasPrefix(target, "/") {
		host, directory = name, place
		if strings.Trim(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@-") != "" || host == "" {
			return replicaTarget{}, fmt.Errorf("the host of the Btrfs replication target %q is not valid", target)
		}
	}
	if !strings.HasPrefix(directory, "/") {
		return replicaTarget{}, fmt.Errorf("the Btrfs replication target %q needs an absolute path", target)
	}
	if slices.Contains(strings.Split(directory, "/"), "..") || strings.ContainsFunc(directory, func(c rune) bool {
		return c <= ' ' || c == 0x7f || strings.ContainsRune("'\"\\`$;&|<>()[]{}*?!#~^", c)
	}) {
		return replicaTarget{}, fmt.Errorf("the path of the Btrfs replication target %q holds a character that a shell could interpret, or \"..\"", target)
	}
	return replicaTarget{host, path.Clean(directory)}, nil
}

func (t replicaTarget) String() string {
	if t.host == "" {
		return t.directory
	}
	return t.host + ":" + t.directory
}

// btrbk is the target as btrbk names it, with the options that it needs.
func (t replicaTarget) btrbk() (target, options string) {
	if t.host == "" {
		return t.directory, ""
	}
	user, host, found := strings.Cut(t.host, "@")
	if !found {
		user, host = "root", t.host
	}
	return "ssh://" + host + t.directory, "ssh_user " + user + "\n"
}

// resolveLocal follows the links of a local target and refuses one that is not
// in another Btrfs filesystem than the pool. The path alone does not tell that:
// the pool can be mounted at several places.
func (b btrfs) resolveLocal(to replicaTarget, pool string) (replicaTarget, error) {
	directory, err := filepath.EvalSymlinks(to.directory)
	if err != nil {
		return to, fmt.Errorf("the replication target must exist: %w", err)
	}
	list, err := b.showFilesystems(pool)
	if err != nil {
		return to, err
	}
	if len(list) == 0 {
		return to, fmt.Errorf("btrfs pool %s is not present", pool)
	}
	out, err := b.answer(b.findmntBin(), "-n", "-r", "-o", "FSTYPE,SOURCE", "--target", directory)
	if err != nil {
		return to, fmt.Errorf("find the filesystem of the replication target %s: %w", directory, err)
	}
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return to, fmt.Errorf("%w: findmnt returned %q", ErrAnswer, out)
		}
		if fields[0] != "btrfs" {
			return to, fmt.Errorf("the replication target %s is on %s, but only a Btrfs filesystem can receive the copy. Is its disk mounted?", directory, fields[0])
		}
		if list[0].backs(btrfsMount{Source: fields[1]}) {
			return to, fmt.Errorf("the replication target %s is in the pool %s of the NAS. A copy there is lost together with the data; choose another filesystem or another host", directory, pool)
		}
	}
	return replicaTarget{directory: directory}, nil
}

// Replicate takes snapshots of the volume and of every subvolume below it, and
// copies them to the target, locally or over SSH. It also removes the expired
// ones there. It succeeds only when all copies are complete.
func (b btrfs) Replicate(volume, target string) error {
	pool, _ := splitVolume(volume)
	if pool != "" && storageplanrule.InPool(target, pool) {
		return fmt.Errorf("the replication target is in the pool %s of the NAS. A copy there is lost together with the data; choose another pool or another host", pool)
	}
	to, err := parseReplicaTarget(target)
	if err != nil {
		return err
	}
	if to.host == "" {
		if to, err = b.resolveLocal(to, pool); err != nil {
			return err
		}
		mp, err := b.Mountpoint(volume)
		if err != nil {
			return err
		}
		if mp = filepath.Clean(mp); to.directory == mp || strings.HasPrefix(to.directory, mp+"/") {
			return fmt.Errorf("the replication target %s is inside the pool mount %s; choose another filesystem or host", to, mp)
		}
	}
	if !btrbkWord(to.directory) {
		return fmt.Errorf("btrbk cannot read the path of the replication target %s", to)
	}
	place, options := to.btrbk()
	volumes, failures := b.btrbkVolumes(volume, place)
	if volumes == "" {
		return failures
	}
	// An interrupted copy is no base for the next one. "clean" removes it.
	if err := b.btrbk(btrbkPolicy+options+volumes, "clean", "run"); err != nil {
		return errors.Join(fmt.Errorf("copy %s to %s: %w", volume, to, err), failures)
	}
	return failures
}
