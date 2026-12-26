// Package desiredstate reads and replaces the Managed Services V2 desired-state
// authority: a directory with one YAML file per application, or one YAML file.
package desiredstate

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
)

// Files maps file names in the authority to their exact bytes.
type Files map[string][]byte

// Equal reports whether both sets have the same names and bytes.
func (files Files) Equal(other Files) bool { return maps.EqualFunc(files, other, bytes.Equal) }

func (files Files) check() error {
	if len(files) == 0 {
		return errors.New("desired authority contains no YAML files")
	}
	if len(files) > inputrule.MaxAuthorityFiles {
		return errTooMany
	}
	for name := range files {
		if !inputrule.AuthorityFile(name) {
			return fmt.Errorf("invalid desired-state file name %q: use lowercase letters, digits and hyphens, ending in .yaml", name)
		}
	}
	return nil
}

var errTooMany = fmt.Errorf("desired authority has more than %d files", inputrule.MaxAuthorityFiles)

// Snapshot is the authority as it was read once.
type Snapshot struct {
	Files Files
	// Split is true for a directory with one file per application.
	Split bool
	// Ignored names the entries that are not application files: a backup copy,
	// but also a name or a link that the authority does not admit. Refusing them
	// would stop every application because of one stray file.
	Ignored []string

	// hidden names the files of editors. They are kept but not reported.
	hidden []string
	path   string
	info   os.FileInfo
}

// SingleName is the name that a one-file authority has in snapshots and history.
func SingleName(path string) string {
	base := filepath.Base(path)
	if filepath.Ext(base) == "" {
		base += ".yaml"
	}
	return base
}

// Read returns the current authority. Without the authority lock, a directory
// can be swapped during the read; the read then starts again.
func Read(path string) (Snapshot, error) {
	for attempt := 0; ; attempt++ {
		snapshot, err := readOnce(path)
		if !errors.Is(err, errReplaced) || attempt == 4 {
			return snapshot, err
		}
	}
}

var errReplaced = errors.New("desired authority changed while it was read")

func readOnce(path string) (Snapshot, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot := Snapshot{path: path, info: info, Split: info.IsDir(), Ignored: []string{}}
	if !snapshot.Split {
		data, err := readRegular(filepath.Dir(path), filepath.Base(path))
		snapshot.Files = Files{SingleName(path): data}
		return snapshot, err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return Snapshot{}, err
	}
	defer root.Close()
	if opened, err := root.Stat("."); err != nil || !os.SameFile(info, opened) {
		return Snapshot{}, errReplaced
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.Files, snapshot.Ignored = Files{}, []string{}
	for _, entry := range entries {
		name := entry.Name()
		// Editors leave hidden and backup files next to the edited file.
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") {
			snapshot.hidden = append(snapshot.hidden, name)
			continue
		}
		if !inputrule.AuthorityFile(name) || !entry.Type().IsRegular() {
			snapshot.Ignored = append(snapshot.Ignored, name)
			continue
		}
		snapshot.Files[name], err = readRoot(root, name)
		if errors.Is(err, os.ErrNotExist) {
			return Snapshot{}, errReplaced
		}
		if err != nil {
			return Snapshot{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	if len(snapshot.Files) > inputrule.MaxAuthorityFiles {
		return Snapshot{}, errTooMany
	}
	return snapshot, nil
}

func readRegular(directory, name string) ([]byte, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readRoot(root, name)
}

func readRoot(root *os.Root, name string) ([]byte, error) {
	original, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !original.Mode().IsRegular() {
		return nil, errors.New("desired authority must be a regular non-symlink file")
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(original, info) {
		return nil, errReplaced
	}
	return appspec.ReadYAML(file)
}

// Revision identifies the exact bytes of the authority.
func (snapshot Snapshot) Revision() string {
	if !snapshot.Split {
		return digest(snapshot.Files[SingleName(snapshot.path)])
	}
	var manifest strings.Builder
	for _, name := range slices.Sorted(maps.Keys(snapshot.Files)) {
		fmt.Fprintf(&manifest, "%s  %s\n", digest(snapshot.Files[name]), name)
	}
	return digest([]byte(manifest.String()))
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// Document combines all files into one desired-state document.
func (snapshot Snapshot) Document() (map[string]any, error) {
	return appspec.ParseFiles(snapshot.Files)
}

// Replace publishes next in one atomic step if the authority still has the
// bytes of this snapshot, and returns the new snapshot. The caller holds the
// authority lock.
func (snapshot Snapshot) Replace(next Files) (Snapshot, error) {
	if err := next.check(); err != nil && (snapshot.Split || len(next) != 1) {
		return Snapshot{}, err
	}
	current, err := Read(snapshot.path)
	if err != nil || !os.SameFile(snapshot.info, current.info) || !current.Files.Equal(snapshot.Files) {
		return Snapshot{}, errors.New("desired authority changed before replacement")
	}
	if next.Equal(snapshot.Files) {
		return current, nil
	}
	uid, gid := owner(snapshot.info)
	single := SingleName(snapshot.path)
	if _, same := next[single]; !snapshot.Split && same && len(next) == 1 {
		err = publish(snapshot.path, snapshot.info.Mode().Perm(), uid, gid, next[single])
	} else if name, one := snapshot.onlyChange(next); snapshot.Split && one {
		err = publish(filepath.Join(snapshot.path, name), snapshot.info.Mode().Perm()&^0o111, uid, gid, next[name])
	} else {
		err = snapshot.swap(next, uid, gid)
	}
	if err != nil {
		return Snapshot{}, err
	}
	return Read(snapshot.path)
}

// SetAside copies the files that next drops or changes to names that the
// authority ignores, and returns those names.
func (snapshot Snapshot) SetAside(next Files) ([]string, error) {
	directory := snapshot.path
	if !snapshot.Split {
		directory = filepath.Dir(directory)
	}
	uid, gid := owner(snapshot.info)
	copies := []string{}
	for _, name := range slices.Sorted(maps.Keys(snapshot.Files)) {
		if data := snapshot.Files[name]; !bytes.Equal(data, next[name]) {
			// The authority lock is held, so no other copy takes the name.
			rejected := name + ".rejected"
			for count := 2; ; count++ {
				if _, err := os.Lstat(filepath.Join(directory, rejected)); errors.Is(err, os.ErrNotExist) {
					break
				} else if err != nil {
					return nil, err
				}
				rejected = fmt.Sprintf("%s.%d.rejected", name, count)
			}
			if err := publish(filepath.Join(directory, rejected), snapshot.info.Mode().Perm()&^0o111, uid, gid, data); err != nil {
				return nil, err
			}
			copies = append(copies, rejected)
		}
	}
	return copies, nil
}

// onlyChange returns the one file that next adds or rewrites. A single file is
// renamed into place, so the directory keeps its identity for open editors.
func (snapshot Snapshot) onlyChange(next Files) (string, bool) {
	var changed []string
	for name, data := range next {
		if previous, present := snapshot.Files[name]; !present || !bytes.Equal(previous, data) {
			changed = append(changed, name)
		}
	}
	for name := range snapshot.Files {
		if _, kept := next[name]; !kept {
			return "", false
		}
	}
	if len(changed) != 1 {
		return "", false
	}
	return changed[0], true
}

func (snapshot Snapshot) swap(next Files, uid, gid int) error {
	mode := snapshot.info.Mode().Perm()
	if !snapshot.Split {
		mode |= (mode & 0o444) >> 2
	}
	staging, err := stage(snapshot.path, next, mode, uid, gid)
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, snapshot.path, unix.RENAME_EXCHANGE); err != nil {
		return fmt.Errorf("unable to publish the desired authority: %w", err)
	}
	// An editor does not take the lock, so it can save between the last read and
	// the exchange. Its file is now in the staging directory.
	previous, err := Read(staging)
	if err != nil || previous.Revision() != snapshot.Revision() {
		err := unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, snapshot.path, unix.RENAME_EXCHANGE)
		return errors.Join(errors.New("desired authority changed before replacement"), err)
	}
	for _, name := range append(previous.hidden, previous.Ignored...) {
		if err := os.Rename(filepath.Join(staging, name), filepath.Join(snapshot.path, name)); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s was not kept in the desired authority: %v\n", name, err)
		}
	}
	syncPublished(filepath.Dir(snapshot.path))
	return nil
}

// syncPublished runs after the new authority is visible. Reporting a failure
// here as a failed change would be wrong: after a power cut either version is
// complete.
func syncPublished(directory string) {
	if err := syncDirectory(directory); err != nil {
		fmt.Fprintf(os.Stderr, "warning: the desired authority is saved but not yet durable: %v\n", err)
	}
}

// Create publishes a new split authority. It fails if the path exists.
func Create(path string, files Files, gid int) (Snapshot, error) {
	staging, err := stage(path, files, 0o750, os.Geteuid(), gid)
	if err != nil {
		return Snapshot{}, err
	}
	defer os.RemoveAll(staging)
	if err := unix.Renameat2(unix.AT_FDCWD, staging, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); err != nil {
		return Snapshot{}, fmt.Errorf("unable to create the desired authority: %w", err)
	}
	syncPublished(filepath.Dir(path))
	return Read(path)
}

// stage writes a complete directory next to path. The caller holds the
// authority lock, so an older staging directory belongs to an interrupted run.
func stage(path string, files Files, mode os.FileMode, uid, gid int) (string, error) {
	if err := files.check(); err != nil {
		return "", err
	}
	parent, prefix := filepath.Dir(path), "."+filepath.Base(path)+".next-"
	if err := removeStaging(parent, prefix); err != nil {
		return "", err
	}
	staging, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return "", err
	}
	for name, data := range files {
		if err == nil {
			err = writeFile(filepath.Join(staging, name), mode&^0o111, uid, gid, data)
		}
	}
	if err == nil {
		err = errors.Join(os.Chown(staging, uid, gid), os.Chmod(staging, mode), syncDirectory(staging))
	}
	if err != nil {
		return "", errors.Join(err, os.RemoveAll(staging))
	}
	return staging, nil
}

// removeStaging deletes what interrupted runs left. The caller holds the lock.
func removeStaging(directory, prefix string) error {
	entries, err := os.ReadDir(directory)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			err = errors.Join(err, os.RemoveAll(filepath.Join(directory, entry.Name())))
		}
	}
	return err
}

func publish(path string, mode os.FileMode, uid, gid int, data []byte) error {
	directory, prefix := filepath.Dir(path), ".nas-v2-authority-"
	if err := removeStaging(directory, prefix); err != nil {
		return err
	}
	staging, err := os.CreateTemp(directory, prefix)
	if err != nil {
		return err
	}
	defer os.Remove(staging.Name())
	if err := finishFile(staging, mode, uid, gid, data); err != nil {
		return err
	}
	if err := os.Rename(staging.Name(), path); err != nil {
		return err
	}
	syncPublished(directory)
	return nil
}

func writeFile(path string, mode os.FileMode, uid, gid int, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- staging name beneath the locked authority
	if err != nil {
		return err
	}
	return finishFile(file, mode, uid, gid, data)
}

func finishFile(file *os.File, mode os.FileMode, uid, gid int, data []byte) error {
	_, err := file.Write(data)
	return errors.Join(err, file.Chown(uid, gid), file.Chmod(mode), file.Sync(), file.Close())
}

func owner(info os.FileInfo) (uid, gid int) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(stat.Uid), int(stat.Gid)
	}
	return os.Geteuid(), os.Getegid()
}

func syncDirectory(path string) error {
	directory, err := os.Open(path) // #nosec G304 -- directory of the selected authority
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
