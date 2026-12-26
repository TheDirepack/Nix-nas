// Package generation publishes the native files of one desired state as an immutable directory, and selects, keeps and removes such directories.
package generation

import (
	"cmp"
	"errors"
	"fmt"
	"github.com/TheDirepack/Nix-nas/go/internal/applyrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
	"io/fs"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"
)

const (
	// AppliedLink is the link to the last generation that was started
	// completely.
	AppliedLink = "applied"
	// SettledLink is the link to the last one that no rollback can take back.
	SettledLink = "settled"
)

func name(revision string, slot int) string {
	if slot == 1 {
		return revision
	}
	return revision + "-" + strconv.Itoa(slot)
}

func Reserve(root, revision string) (string, error) {
	if !inputrule.Revision(revision) {
		return "", fmt.Errorf("invalid desired-state Git revision %q", revision)
	}
	if err := os.MkdirAll(root, 0o755); err != nil { // #nosec G301 -- consumer groups traverse the generation parent
		return "", err
	}
	if err := statefile.EnsureRealDirectory(root); err != nil {
		return "", err
	}
	for slot := 1; slot <= applyrule.MaxSlot; slot++ {
		path := filepath.Join(root, name(revision, slot))
		if err := os.Mkdir(path, 0o700); err == nil {
			return path, nil
		} else if !errors.Is(err, os.ErrExist) {
			return "", err
		}
		if err := statefile.EnsureRealDirectory(path); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("too many generations exist for desired revision %s", revision)
}

func ReaderGID(group string) (int, error) {
	if group == "" {
		return -1, nil
	}
	var found *user.Group
	var err error
	if _, parseErr := strconv.ParseUint(group, 10, 32); parseErr == nil {
		found, err = user.LookupGroupId(group)
	} else {
		found, err = user.LookupGroup(group)
	}
	if err != nil {
		return -1, fmt.Errorf("sealed generation reader group %q does not exist", group)
	}
	return strconv.Atoi(found.Gid)
}

func setGenerationMode(root *os.Root, name string, gid int, mode fs.FileMode) error {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	if gid >= 0 {
		if err := file.Chown(-1, gid); err != nil {
			return err
		}
	}
	return file.Chmod(mode) // #nosec G302 -- sealed directory and file modes are selected below
}

func Seal(path string, gid int) error {
	if err := statefile.EnsureRealDirectory(path); err != nil {
		return err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	var files, dirs []string
	if err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, name)
		} else if d.Type().IsRegular() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Nlink != 1 {
				return fmt.Errorf("generation entry %s must not share its inode", name)
			}
			files = append(files, name)
		} else {
			return fmt.Errorf("generation entry %s must be a regular file or directory", name)
		}
		return nil
	}); err != nil {
		return err
	}
	dirMode, fileMode := fs.FileMode(0o500), fs.FileMode(0o400)
	if gid >= 0 {
		dirMode, fileMode = 0o550, 0o440
	}
	for _, file := range files {
		if err := setGenerationMode(root, file, gid, fileMode); err != nil {
			return err
		}
	}
	// Seal descendants before their parents so traversal remains available.
	slices.Reverse(dirs)
	for _, dir := range dirs {
		if err := setGenerationMode(root, dir, gid, dirMode); err != nil {
			return err
		}
	}
	return nil
}

// ReselectApplied runs before an apply, under the lock of the authority. A run
// that ended between the selection of its generation and its confirmation left
// current on a generation that was never fully started. Until the new one is
// published, status, portal and backup must describe the last known good.
func ReselectApplied(current, applied string, syncDirectory func(string) error) (string, error) {
	good, err := Selected(applied, false)
	if err != nil || good == "" {
		return "", err
	}
	if selected, err := Selected(current, true); err == nil && selected == good {
		return "", syncDirectory(filepath.Dir(current))
	}
	target, err := filepath.Rel(filepath.Dir(current), good)
	if err != nil {
		return "", err
	}
	return good, statefile.ReplaceLink(current, target, syncDirectory)
}

type Publication struct {
	Generation, Root, Current, ExpectedRevision, DesiredRevision, ReaderGroup string
	Compatibility                                                             map[string]string
}

func (publication Publication) Publish(syncDirectory func(string) error) (string, error) {
	return publication.PublishChecked(syncDirectory, nil)
}

// PublishChecked returns an outcome.Error together with the generation when it
// is selected and only a directory sync failed.
func (publication Publication) PublishChecked(syncDirectory func(string) error, checkAuthority func() error) (string, error) {
	if publication.Root == "" || publication.Generation == "" || publication.Current == "" {
		return "", errors.New("generation publication requires its root, candidate, and current link")
	}
	root, generation, current := filepath.Clean(publication.Root), filepath.Clean(publication.Generation), filepath.Clean(publication.Current)
	switch applyrule.Publish(publication.ExpectedRevision, publication.DesiredRevision, filepath.Base(generation), filepath.Dir(generation) == root) {
	case applyrule.PublishOK: // the candidate is admitted
	case applyrule.PublishRevision:
		return "", errors.New("invalid desired-state Git revision")
	case applyrule.PublishMixed:
		return "", errors.New("desired state changed while the generation was compiling; refusing to publish a mixed revision")
	case applyrule.PublishOutside:
		return "", errors.New("generation directory is outside the generation root")
	case applyrule.PublishName:
		return "", errors.New("generation directory is not keyed by the expected desired-state revision")
	}
	if err := statefile.EnsureRealDirectory(root); err != nil {
		return "", err
	}
	parent := filepath.Dir(current)
	links := slices.Sorted(maps.Keys(publication.Compatibility))
	for _, stable := range links {
		relative := publication.Compatibility[stable]
		if !applyrule.Inside(relative) {
			return "", fmt.Errorf("invalid compatibility target for %s: %s", stable, relative)
		}
		if filepath.Dir(stable) != parent {
			return "", fmt.Errorf("compatibility path must share the current-link parent: %s", stable)
		}
		if filepath.Clean(stable) == current {
			return "", errors.New("compatibility path must not replace the current-generation link")
		}
	}
	gid, err := ReaderGID(publication.ReaderGroup)
	if err != nil {
		return "", err
	}
	if err := Seal(generation, gid); err != nil {
		return "", err
	}
	if gid >= 0 {
		top, err := os.OpenRoot(root)
		if err != nil {
			return "", err
		}
		err = errors.Join(setGenerationMode(top, ".", gid, 0o750), top.Close())
		if err != nil {
			return "", err
		}
	}
	err = syncDirectory(root)
	if err != nil {
		return "", err
	}
	if info, err := os.Lstat(current); err == nil && info.Mode()&os.ModeSymlink == 0 {
		return "", errors.New("current generation path must be a symbolic link")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// Stable paths always traverse current; select the sealed generation last.
	var unsynced error
	for _, stable := range links {
		target := filepath.Join(filepath.Base(current), publication.Compatibility[stable])
		if err := statefile.ReplaceLink(stable, target, syncDirectory); outcome.IsCommitted(err) {
			unsynced = errors.Join(unsynced, err)
		} else if err != nil {
			return "", err
		}
	}
	target, err := filepath.Rel(parent, generation)
	if err != nil {
		return "", err
	}
	if checkAuthority != nil {
		err = checkAuthority()
		if err != nil {
			return "", err
		}
	}
	if err := statefile.ReplaceLink(current, target, syncDirectory); outcome.IsCommitted(err) {
		unsynced = errors.Join(unsynced, err)
	} else if err != nil {
		return "", err
	}
	return generation, outcome.Committed("generation "+filepath.Base(generation), unsynced)
}

func Selected(current string, required bool) (string, error) {
	info, err := os.Lstat(current)
	if errors.Is(err, os.ErrNotExist) && !required {
		return "", nil
	}
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return "", errors.New("current generation link cannot be resolved safely")
	}
	resolved, err := filepath.EvalSymlinks(current)
	if err != nil {
		return "", errors.New("current generation link cannot be resolved safely")
	}
	if err := statefile.EnsureRealDirectory(resolved); err != nil {
		return "", errors.New("current generation link cannot be resolved safely")
	}
	return filepath.Abs(resolved)
}

func Discard(path, current string) error {
	if _, _, ok := applyrule.ParseName(filepath.Base(path)); !ok {
		return fmt.Errorf("invalid generation to discard %s", path)
	}
	if err := statefile.EnsureRealDirectory(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return err
	}
	verify := func() error {
		selected, err := Selected(current, false)
		if err == nil && selected == resolved {
			return fmt.Errorf("refusing to discard current generation %s", path)
		}
		return err
	}
	err = verify()
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	// Removing a sealed generation requires owner write access to its directories.
	if err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			err = setGenerationMode(root, name, -1, 0o700)
		}
		return err
	}); err != nil {
		return err
	}
	err = verify()
	if err != nil {
		return err
	}
	return os.RemoveAll(path)
}

// AppliedState is the file next to the current link that records what the last
// successful apply started.
const AppliedState = "systemd-reconciled.json"

// ReadApplied returns the state of the last successful apply since the boot, or
// nil. The file is absent until the first one succeeds.
func ReadApplied(runtime string) (*unitplan.State, error) {
	var state unitplan.State
	raw, err := statefile.Decode(filepath.Join(runtime, AppliedState), false, &state)
	if err != nil || raw == nil {
		return nil, err
	}
	return &state, nil
}

// inUse names the generations that a removal would break: the ones that live
// units link to, and the last applied and settled ones.
func inUse(root, runtime string) (unitplan.Set, error) {
	state, err := ReadApplied(runtime)
	if err != nil {
		return nil, err
	}
	used := state.GenerationsInUse(root)
	for _, link := range []string{AppliedLink, SettledLink} {
		last, err := Selected(filepath.Join(runtime, link), false)
		if err != nil {
			return nil, fmt.Errorf("last %s generation: %w", link, err)
		}
		if last != "" {
			used[filepath.Base(last)] = true
		}
	}
	return used, nil
}

// Prune removes old generations, except the selected one and those in use.
func Prune(root, current string, retain int) ([]string, error) {
	if retain < 1 {
		return nil, errors.New("generation retention must be at least one")
	}
	if err := statefile.EnsureRealDirectory(root); errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	} else if err != nil {
		return nil, err
	}
	selected, err := Selected(current, true)
	if err != nil {
		return nil, fmt.Errorf("current generation link does not resolve beneath the generation root: %w", err)
	}
	canonicalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	canonicalRoot, err = filepath.Abs(canonicalRoot)
	if err != nil || filepath.Dir(selected) != canonicalRoot {
		return nil, errors.New("current generation link does not resolve beneath the generation root")
	}
	used, err := inUse(root, filepath.Dir(current))
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		name     string
		modified time.Time
	}
	var candidates []candidate
	for _, entry := range entries {
		if _, _, ok := applyrule.ParseName(entry.Name()); !entry.IsDir() || !ok {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, candidate{entry.Name(), info.ModTime()})
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		return cmp.Or(b.modified.Compare(a.modified), cmp.Compare(b.name, a.name))
	})
	removed, newer := []string{}, 0
	for _, candidate := range candidates {
		live := filepath.Join(canonicalRoot, candidate.name) == selected
		if !applyrule.Removable(live, used[candidate.name], newer, retain) {
			if !live && !used[candidate.name] {
				newer++
			}
			continue
		}
		path := filepath.Join(root, candidate.name)
		if err := Discard(path, current); err != nil {
			return nil, fmt.Errorf("unable to prune old generation %s: %w", path, err)
		}
		removed = append(removed, path)
	}
	return removed, nil
}
