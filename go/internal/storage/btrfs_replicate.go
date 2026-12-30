package storage

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// childReplicas is the directory of a target with the copies of the subvolumes
// below the replicated volume. `btrfs receive` makes read-only subvolumes, so a
// child cannot be put back into the copy of its parent.
const childReplicas = "children"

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

// child is the place for the copies of a subvolume below the replicated one.
func (t replicaTarget) child(below string) replicaTarget {
	return replicaTarget{t.host, path.Join(t.directory, childReplicas, below)}
}

// snapshotPrefix marks the snapshots on the NAS that belong to this target.
// Each target needs its own newest one as the base of the next copy.
func (t replicaTarget) snapshotPrefix() string {
	sum := sha256.Sum256([]byte(t.String()))
	return "sync-" + hex.EncodeToString(sum[:4]) + "-"
}

// shellQuote makes one word of a POSIX shell.
func shellQuote(word string) string {
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

// received lists what the target holds. create also makes its directory.
func (b btrfs) received(t replicaTarget, create bool) (map[string]bool, error) {
	names := map[string]bool{}
	if t.host == "" {
		if create {
			if err := os.MkdirAll(t.directory, 0o755); err != nil { // #nosec G301 -- a parent of read-only copies that keep their own modes
				return nil, err
			}
		}
		entries, err := os.ReadDir(t.directory)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			names[entry.Name()] = true
		}
		return names, nil
	}
	directory := shellQuote(t.directory)
	command := []string{b.sshBin(), "--", t.host}
	if create {
		command = append(command, "mkdir", "-p", "--", directory, "&&")
	}
	out, err := b.answer(append(command, "ls", "-1", "--", directory)...)
	if err != nil {
		return nil, fmt.Errorf("read the replication target %s: %w", t, err)
	}
	for name := range strings.Lines(out) {
		names[strings.TrimSpace(name)] = true
	}
	return names, nil
}

// on is a command for the machine of the target. It gets the path last.
func (b btrfs) on(t replicaTarget, path string, words ...string) []string {
	if t.host == "" {
		return slices.Concat([]string{b.btrfsBin()}, words, []string{path})
	}
	return slices.Concat([]string{b.sshBin(), "--", t.host, "btrfs"}, words, []string{shellQuote(path)})
}

// receivedFrom is the UUID of the snapshot that a copy on the target was made
// from. It is empty for a copy that btrfs receive did not finish: that sets it
// at the end of the stream, and send needs it to find the base of a difference.
func (b btrfs) receivedFrom(t replicaTarget, name string) (string, error) {
	out, err := b.answer(b.on(t, path.Join(t.directory, name), "subvolume", "show")...)
	if err != nil {
		return "", fmt.Errorf("read the copy %s in %s: %w", name, t, err)
	}
	return subvolumeFacts(out)["Received UUID"], nil
}

// parent is the newest of the older snapshots that the target has completely,
// or empty when the next copy must hold all data.
func (b btrfs) parent(mp string, older []string, have map[string]bool, to replicaTarget) (string, error) {
	for _, name := range slices.Backward(older) {
		if !have[name] {
			continue
		}
		origin, err := b.receivedFrom(to, name)
		if err != nil {
			return "", err
		}
		if origin == "" {
			continue
		}
		out, err := b.answer(b.btrfsBin(), "subvolume", "show", b.SnapshotPath(mp, name))
		if err != nil {
			return "", err
		}
		facts := subvolumeFacts(out)
		// A volume that was itself received passes its first UUID on.
		if cmp.Or(facts["Received UUID"], facts["UUID"]) == origin {
			return name, nil
		}
	}
	return "", nil
}

// send copies the snapshot name of volume to the target, as the difference to
// the newest older one that both sides have. The older ones of this target are
// then no longer needed on the NAS.
func (b btrfs) send(volume, name, prefix string, to replicaTarget, create bool) error {
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return err
	}
	have, err := b.received(to, create)
	if err != nil {
		return err
	}
	existing, err := b.NewestSnapshots(volume)
	if err != nil {
		return err
	}
	var older []string
	for _, snap := range existing {
		if strings.HasPrefix(snap.Name, prefix) && snap.Name != name {
			older = append(older, snap.Name)
		}
	}
	// The names end with the time. The time of the directory is that of its
	// files and not of the snapshot.
	slices.Sort(older)
	parent, err := b.parent(mp, older, have, to)
	if err != nil {
		return err
	}
	argv := []string{b.btrfsBin(), "send", "--proto", "0", "--compressed-data"}
	if parent != "" {
		argv = append(argv, "-p", b.SnapshotPath(mp, parent))
	}
	argv = append(argv, b.SnapshotPath(mp, name))
	if err := b.streamPipe(argv, b.on(to, to.directory, "receive", "--")); err != nil {
		// What was received until then uses space and is no copy. The name is new,
		// so it can only be of this run.
		if origin, showErr := b.receivedFrom(to, name); showErr == nil && origin == "" {
			_, _ = b.answer(b.on(to, path.Join(to.directory, name), "subvolume", "delete")...)
		}
		return err
	}
	for _, replaced := range older {
		// One that stays costs space and is tried again with the next copy.
		_ = b.DestroySnapshot(volume, replaced)
	}
	return nil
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

// Replicate copies volume and every subvolume below it to the target with
// btrfs send and receive, locally or over SSH. `btrfs send` leaves out what is
// in another subvolume, so each of them is a copy of its own. It succeeds only
// when all of them are complete.
func (b btrfs) Replicate(volume, target string) error {
	pool, _ := splitVolume(volume)
	if pool != "" && storageplanrule.InPool(target, pool) {
		return fmt.Errorf("the replication target is in the pool %s of the NAS. A copy there is lost together with the data; choose another pool or another host", pool)
	}
	to, err := parseReplicaTarget(target)
	if err != nil {
		return err
	}
	mp, err := b.Mountpoint(volume)
	if err != nil {
		return err
	}
	prefix := to.snapshotPrefix()
	if to.host == "" {
		if to, err = b.resolveLocal(to, pool); err != nil {
			return err
		}
	}
	if mp = filepath.Clean(mp); to.host == "" && (to.directory == mp || strings.HasPrefix(to.directory, mp+"/")) {
		return fmt.Errorf("the replication target %s is inside the pool mount %s; choose another filesystem or host", to, mp)
	}
	children, err := b.Children(volume)
	if err != nil {
		return fmt.Errorf("list the subvolumes of %s, which a copy must hold: %w", volume, err)
	}
	name := prefix + b.now().Format("20060102T150405.000000000Z")
	// Take all snapshots first, so that their data is of nearly the same moment.
	volumes := append([]string{volume}, children...)
	for i, each := range volumes {
		if err := b.CreateSnapshot(each, name); err != nil {
			for _, made := range volumes[:i] {
				_ = b.DestroySnapshot(made, name)
			}
			return fmt.Errorf("snapshot %s for the replication: %w", each, err)
		}
	}
	drop := func(volumes ...string) {
		for _, each := range volumes {
			_ = b.DestroySnapshot(each, name)
		}
	}
	// Without a copy of the volume itself the target does not work at all.
	if err := b.send(volume, name, prefix, to, false); err != nil {
		drop(volumes...)
		return fmt.Errorf("copy %s to %s: %w", volume, to, err)
	}
	var failures []error
	for _, child := range children {
		if err := b.send(child, name, prefix, to.child(strings.TrimPrefix(child, volume+"/")), true); err != nil {
			drop(child)
			failures = append(failures, fmt.Errorf("the replica is incomplete, because %s was not copied to %s: %w", child, to, err))
		}
	}
	return errors.Join(failures...)
}
