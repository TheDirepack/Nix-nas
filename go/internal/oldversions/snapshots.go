package oldversions

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
)

// maxSnapshots bounds the work for one page. The NAS itself keeps about sixty.
const maxSnapshots = 500

// history is the snapshots that hold a file or folder, and its place in them.
type history struct {
	backend   storage.Backend
	mount     string // of the volume with the file
	place     string // below the mount point
	snapshots []storage.Snapshot
}

// history finds the volume from the mount table, because a folder of the share
// tree can be a dataset of its own. For a file that is gone this is the volume
// that would hold it now.
func (s *server) history(name string) (history, error) {
	disk := filepath.Join(s.shares, name)
	mount := backupstatus.ContainingMount(disk, s.mounts())
	expectedFS := s.backend.Filesystem()
	if mount == nil || expectedFS == "" || mount.Filesystem != expectedFS {
		return history{}, errors.New("the storage is not available")
	}
	place, err := filepath.Rel(mount.Point, disk)
	if err != nil {
		return history{}, err
	}
	query := mount.Source
	if expectedFS == "btrfs" {
		query = mount.Point
	}
	all, err := s.backend.NewestSnapshots(query)
	if err != nil {
		return history{}, err
	}
	found := history{backend: s.backend, mount: mount.Point, place: place}
	for _, snapshot := range all {
		// Those of a running backup go away with it. A visit would delay that.
		if !backuprule.SnapshotName(snapshot.Name) && len(found.snapshots) < maxSnapshots {
			found.snapshots = append(found.snapshots, snapshot)
		}
	}
	return found, nil
}

func (h history) find(name string) (storage.Snapshot, error) {
	for _, snapshot := range h.snapshots {
		if snapshot.Name == name {
			return snapshot, nil
		}
	}
	return storage.Snapshot{}, errHidden
}

// open returns the path of a file or folder in a snapshot. It follows no
// symbolic link: a link could lead to a folder with other rules. Nothing in a
// snapshot changes, so the path stays what it was during the check.
func (h history) open(snapshot, below string) (string, fs.FileInfo, error) {
	found := h.backend.SnapshotPath(h.mount, snapshot)
	info, err := os.Lstat(found)
	for part := range strings.SplitSeq(filepath.Join(h.place, below), "/") {
		if err != nil {
			break
		}
		if !info.IsDir() {
			return "", nil, errHidden
		}
		found = filepath.Join(found, part)
		info, err = os.Lstat(found)
	}
	if err != nil {
		return "", nil, errHidden
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return "", nil, errHidden
	}
	return found, info, nil
}

// version is one state of a file, with the newest snapshot that has it.
type version struct {
	snapshot storage.Snapshot
	size     int64
	modified time.Time
}

// versions lists the different states of a file, the newest first.
func (h history) versions() []version {
	var found []version
	for _, snapshot := range h.snapshots {
		_, info, err := h.open(snapshot.Name, "")
		if err != nil || info.IsDir() {
			continue
		}
		next := version{snapshot: snapshot, size: info.Size(), modified: info.ModTime()}
		if len(found) == 0 || found[len(found)-1].size != next.size || !found[len(found)-1].modified.Equal(next.modified) {
			found = append(found, next)
		}
	}
	return found
}
