package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
)

const maxGenerationSlot = 9999

func generationName(revision string, slot int) string {
	if slot == 1 {
		return revision
	}
	return revision + "-" + strconv.Itoa(slot)
}

func parseGenerationName(name string) (revision string, slot int, ok bool) {
	revision, raw, hasSlot := strings.Cut(name, "-")
	if !inputrule.Revision(revision) {
		return "", 0, false
	}
	if !hasSlot {
		return revision, 1, true
	}
	slot, err := strconv.Atoi(raw)
	if err != nil || slot < 2 || slot > maxGenerationSlot || strconv.Itoa(slot) != raw {
		return "", 0, false
	}
	return revision, slot, true
}

func ensureRealDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("generation path is not a real directory: %s", path)
	}
	return nil
}

func reserveGeneration(root, revision string) (string, error) {
	if !inputrule.Revision(revision) {
		return "", fmt.Errorf("invalid desired-state Git revision %q", revision)
	}
	if err := os.MkdirAll(root, 0o755); err != nil { // #nosec G301 -- consumer groups traverse the generation parent
		return "", err
	}
	if err := ensureRealDirectory(root); err != nil {
		return "", err
	}
	for slot := 1; slot <= maxGenerationSlot; slot++ {
		path := filepath.Join(root, generationName(revision, slot))
		if err := os.Mkdir(path, 0o700); err == nil {
			return path, nil
		} else if !errors.Is(err, os.ErrExist) {
			return "", err
		}
		if err := ensureRealDirectory(path); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("too many generations exist for desired revision %s", revision)
}

func generationReaderGID(group string) (int, error) {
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

func sealGeneration(path string, gid int) error {
	if err := ensureRealDirectory(path); err != nil {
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

// replaceGenerationLink returns an outcome.Error when the link names the target
// and only the sync of its directory failed.
func replaceGenerationLink(path, target string, syncDirectory func(string) error) error {
	parent := filepath.Dir(path)
	staging, err := os.MkdirTemp(parent, ".nas-v2-link-")
	if err != nil {
		return err
	}
	defer os.Remove(staging)
	candidate := filepath.Join(staging, "link")
	if err := os.Symlink(target, candidate); err != nil {
		return err
	}
	defer os.Remove(candidate)
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info != nil && info.Mode()&os.ModeSymlink == 0 && !info.Mode().IsRegular() {
		return fmt.Errorf("invalid generation link destination %s", path)
	}
	if err := os.Rename(candidate, path); err != nil {
		return err
	}
	return outcome.Committed("generation link "+path, syncDirectory(parent))
}

// reselectApplied runs before an apply, under the lock of the authority. A run
// that ended between the selection of its generation and its confirmation left
// current on a generation that was never fully started. Until the new one is
// published, status, portal and backup must describe the last known good.
func reselectApplied(current, applied string, syncDirectory func(string) error) (string, error) {
	good, err := selectedGeneration(applied, false)
	if err != nil || good == "" {
		return "", err
	}
	if selected, err := selectedGeneration(current, true); err == nil && selected == good {
		return "", syncDirectory(filepath.Dir(current))
	}
	target, err := filepath.Rel(filepath.Dir(current), good)
	if err != nil {
		return "", err
	}
	return good, replaceGenerationLink(current, target, syncDirectory)
}

type generationPublication struct {
	Generation, Root, Current, ExpectedRevision, DesiredRevision, ReaderGroup string
	Compatibility                                                             map[string]string
}

func (publication generationPublication) publish(syncDirectory func(string) error) (string, error) {
	return publication.publishChecked(syncDirectory, nil)
}

// publishChecked returns an outcome.Error together with the generation when it
// is selected and only a directory sync failed.
func (publication generationPublication) publishChecked(syncDirectory func(string) error, checkAuthority func() error) (string, error) {
	if publication.Root == "" || publication.Generation == "" || publication.Current == "" {
		return "", errors.New("generation publication requires its root, candidate, and current link")
	}
	if !inputrule.Revision(publication.ExpectedRevision) {
		return "", errors.New("invalid desired-state Git revision")
	}
	if publication.ExpectedRevision != publication.DesiredRevision {
		return "", errors.New("desired state changed while the generation was compiling; refusing to publish a mixed revision")
	}
	root, generation, current := filepath.Clean(publication.Root), filepath.Clean(publication.Generation), filepath.Clean(publication.Current)
	if filepath.Dir(generation) != root {
		return "", errors.New("generation directory is outside the generation root")
	}
	if revision, _, ok := parseGenerationName(filepath.Base(generation)); !ok || revision != publication.ExpectedRevision {
		return "", errors.New("generation directory is not keyed by the expected desired-state revision")
	}
	if err := ensureRealDirectory(root); err != nil {
		return "", err
	}
	parent := filepath.Dir(current)
	links := slices.Sorted(maps.Keys(publication.Compatibility))
	for _, stable := range links {
		relative := publication.Compatibility[stable]
		if !nativerule.SafeDirectiveValue(relative) || !filepath.IsLocal(relative) || filepath.Clean(relative) != relative || relative == "." {
			return "", fmt.Errorf("invalid compatibility target for %s: %s", stable, relative)
		}
		if filepath.Dir(stable) != parent {
			return "", fmt.Errorf("compatibility path must share the current-link parent: %s", stable)
		}
		if filepath.Clean(stable) == current {
			return "", errors.New("compatibility path must not replace the current-generation link")
		}
	}
	gid, err := generationReaderGID(publication.ReaderGroup)
	if err != nil {
		return "", err
	}
	if err := sealGeneration(generation, gid); err != nil {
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
		if err := replaceGenerationLink(stable, target, syncDirectory); outcome.IsCommitted(err) {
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
	if err := replaceGenerationLink(current, target, syncDirectory); outcome.IsCommitted(err) {
		unsynced = errors.Join(unsynced, err)
	} else if err != nil {
		return "", err
	}
	return generation, outcome.Committed("generation "+filepath.Base(generation), unsynced)
}

func selectedGeneration(current string, required bool) (string, error) {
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
	if err := ensureRealDirectory(resolved); err != nil {
		return "", errors.New("current generation link cannot be resolved safely")
	}
	return filepath.Abs(resolved)
}

func discardGeneration(path, current string) error {
	if _, _, ok := parseGenerationName(filepath.Base(path)); !ok {
		return fmt.Errorf("invalid generation to discard %s", path)
	}
	if err := ensureRealDirectory(path); err != nil {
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
		selected, err := selectedGeneration(current, false)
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

// pruneGenerations removes old generations, except those in use: the names in
// keep are the ones that live units link to and the last applied one.
func pruneGenerations(root, current string, retain int, keep reconcileSet) ([]string, error) {
	if retain < 1 {
		return nil, errors.New("generation retention must be at least one")
	}
	if err := ensureRealDirectory(root); errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	} else if err != nil {
		return nil, err
	}
	selected, err := selectedGeneration(current, true)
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
		if _, _, ok := parseGenerationName(entry.Name()); !entry.IsDir() || !ok {
			continue
		}
		if filepath.Join(canonicalRoot, entry.Name()) == selected || keep[entry.Name()] {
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
	removed := []string{}
	if retain > len(candidates) {
		return removed, nil
	}
	for _, candidate := range candidates[retain-1:] {
		path := filepath.Join(root, candidate.name)
		if err := discardGeneration(path, current); err != nil {
			return nil, fmt.Errorf("unable to prune old generation %s: %w", path, err)
		}
		removed = append(removed, path)
	}
	return removed, nil
}

func runGeneration(args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("generation", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("root", "", "generation root")
	path := flags.String("path", "", "one generation, or for select the link that names it")
	current := flags.String("current", "", "current generation link")
	revision := flags.String("revision", "", "desired Git revision")
	readerGroup := flags.String("reader-group", "", "reader group for sealed files")
	retain := flags.Int("retain", 3, "number of generations to retain")
	if len(args) == 0 || flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return 2
	}
	if (args[0] == "allocate" || args[0] == "prune") && *root == "" ||
		(args[0] == "discard" || args[0] == "seal" || args[0] == "select") && *path == "" ||
		(args[0] == "prune" || args[0] == "discard" || args[0] == "select") && *current == "" {
		fmt.Fprintln(stderr, "missing paths for V2 generation operation")
		return 2
	}

	var result any
	var err error
	switch args[0] {
	case "allocate":
		result, err = reserveGeneration(*root, *revision)
	case "publish":
		var publication generationPublication
		err = decodeDescriptor(io.LimitReader(input, 1<<20), &publication)
		if err == nil {
			result, err = publication.publish(nascommon.FsyncDirectory)
		}
	case "prune":
		result, err = pruneGenerations(*root, *current, *retain, nil)
	case "discard":
		err = discardGeneration(*path, *current)
	case "select":
		// Record the generation of one link in another one.
		var selected string
		if selected, err = selectedGeneration(*path, true); err == nil {
			if selected, err = filepath.Rel(filepath.Dir(*current), selected); err == nil {
				err = replaceGenerationLink(*current, selected, nascommon.FsyncDirectory)
			}
		}
	case "seal":
		var gid int
		gid, err = generationReaderGID(*readerGroup)
		if err == nil {
			err = sealGeneration(*path, gid)
		}
	default:
		fmt.Fprintln(stderr, "invalid V2 generation operation")
		return 2
	}
	if outcome.IsCommitted(err) {
		fmt.Fprintf(stderr, "warning: %v\n", err)
		err = nil
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
