package storage

import (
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
	if before, after, found := strings.Cut(target, ":"); found && !strings.HasPrefix(target, "/") {
		host, directory = before, after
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
	argv := []string{b.btrfsBin(), "send", "--proto", "0", "--compressed-data"}
	for _, parent := range slices.Backward(older) {
		if have[parent] {
			argv = append(argv, "-p", b.SnapshotPath(mp, parent))
			break
		}
	}
	argv = append(argv, b.SnapshotPath(mp, name))
	receive := []string{b.btrfsBin(), "receive", "--", to.directory}
	if to.host != "" {
		receive = []string{b.sshBin(), "--", to.host, "btrfs", "receive", "--", shellQuote(to.directory)}
	}
	if err := b.streamPipe(argv, receive); err != nil {
		return err
	}
	for _, replaced := range older {
		// One that stays costs space and is tried again with the next copy.
		_ = b.DestroySnapshot(volume, replaced)
	}
	return nil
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
	if mp = filepath.Clean(mp); to.host == "" && (to.directory == mp || strings.HasPrefix(to.directory, mp+"/")) {
		return fmt.Errorf("the replication target %s is inside the pool mount %s; choose another filesystem or host", to, mp)
	}
	children, err := b.Children(volume)
	if err != nil {
		return fmt.Errorf("list the subvolumes of %s, which a copy must hold: %w", volume, err)
	}
	prefix := to.snapshotPrefix()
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
