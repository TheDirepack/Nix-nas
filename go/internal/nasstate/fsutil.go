package nasstate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/stateio"
	"golang.org/x/sys/unix"
)

// lstatMode reports the file mode of path without following symlinks; a
// missing path is (0, false, nil).
func lstatMode(path string) (fs.FileMode, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return info.Mode(), true, nil
}

func pathExists(path string) (bool, error) {
	_, exists, err := lstatMode(path)
	return exists, err
}

// EnsureSafeTree refuses symlinks and special files anywhere below an
// authority; a missing path is accepted.
func EnsureSafeTree(path string) error {
	mode, exists, err := lstatMode(path)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if mode&fs.ModeSymlink != 0 {
		return stateErrorf("State authority may not be a symlink: %s", path)
	}
	if mode.IsRegular() {
		return nil
	}
	if !mode.IsDir() {
		return stateErrorf("State authority is not a regular file or directory: %s", path)
	}
	return filepath.WalkDir(path, func(child string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if child == path {
			return nil
		}
		kind := entry.Type()
		if kind&fs.ModeSymlink != 0 {
			return stateErrorf("State authority contains a symlink: %s", child)
		}
		if !kind.IsDir() && !kind.IsRegular() {
			return stateErrorf("State authority contains an unsupported object: %s", child)
		}
		return nil
	})
}

// hashPath digests an authority tree with the same code that verifies bundle
// payloads.
func hashPath(path string) (string, error) {
	if err := EnsureSafeTree(path); err != nil {
		return "", err
	}
	return stateio.DigestPath(path)
}

const maxSourceSymlinks = 40

const (
	directoryFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fileFlags      = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
)

// openSourceParent opens the directory holding an authority without following
// writable links.
//
// Authorities can sit in directories owned by the service they describe, and
// export runs as root while that service may still be running. A symlink is
// followed only when root or the caller controls it and its directory, and
// its target is walked with the same rule rather than resolved by the kernel.
func openSourceParent(path string) (int, error) {
	// #nosec G115 -- Linux returns a uid_t from geteuid, which is an unsigned 32-bit ID.
	trusted := map[uint32]bool{0: true, uint32(os.Geteuid()): true}
	var pending []string
	for _, part := range strings.Split(filepath.Dir(path), "/") {
		if part != "" {
			pending = append(pending, part)
		}
	}
	followed := 0
	fd, err := unix.Open("/", directoryFlags, 0)
	if err != nil {
		return -1, causedErrorf(err, "Unable to open state authority parent safely: %s: %v", path, err)
	}
	fail := func(err error) (int, error) {
		_ = unix.Close(fd)
		return -1, causedErrorf(err, "Unable to open state authority parent safely: %s: %v", path, err)
	}
	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]
		if part == "" || part == "." {
			continue
		}
		var metadata unix.Stat_t
		if err := unix.Fstatat(fd, part, &metadata, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return fail(err)
		}
		if metadata.Mode&unix.S_IFMT != unix.S_IFLNK {
			child, err := unix.Openat(fd, part, directoryFlags, 0)
			if err != nil {
				return fail(err)
			}
			_ = unix.Close(fd)
			fd = child
			continue
		}
		var container unix.Stat_t
		if err := unix.Fstat(fd, &container); err != nil {
			return fail(err)
		}
		if !trusted[metadata.Uid] || !trusted[container.Uid] || container.Mode&0o022 != 0 {
			_ = unix.Close(fd)
			return -1, stateErrorf("State authority path crosses an untrusted symlink: %s", path)
		}
		followed++
		if followed > maxSourceSymlinks {
			_ = unix.Close(fd)
			return -1, stateErrorf("State authority path has too many symlinks: %s", path)
		}
		buffer := make([]byte, 4096)
		count, err := unix.Readlinkat(fd, part, buffer)
		if err != nil {
			return fail(err)
		}
		target := string(buffer[:count])
		var parts []string
		for _, item := range strings.Split(target, "/") {
			if item != "" {
				parts = append(parts, item)
			}
		}
		if strings.HasPrefix(target, "/") {
			child, err := unix.Open("/", directoryFlags, 0)
			if err != nil {
				return fail(err)
			}
			_ = unix.Close(fd)
			fd = child
		}
		pending = append(parts, pending...)
	}
	return fd, nil
}

// copyListHook runs between listing a directory and copying its entries so
// tests can swap an entry for a symlink at the worst moment.
var copyListHook func(display string, names []string)

func copyOpenFile(source int, metadata unix.Stat_t, target string) (err error) {
	// #nosec G304 -- destination is inside private export staging and opened with O_EXCL and O_NOFOLLOW.
	output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := output.Close(); err == nil {
			err = closeErr
		}
	}()
	buffer := make([]byte, copyChunk)
	for {
		count, readErr := unix.Read(source, buffer)
		if readErr == unix.EINTR {
			continue
		}
		if readErr != nil {
			return readErr
		}
		if count == 0 {
			break
		}
		if _, err := output.Write(buffer[:count]); err != nil {
			return err
		}
	}
	if err := output.Chmod(fs.FileMode(metadata.Mode & 0o777)); err != nil {
		return err
	}
	return setTimes(target, metadata)
}

func setTimes(target string, metadata unix.Stat_t) error {
	times := []unix.Timespec{metadata.Atim, metadata.Mtim}
	return unix.UtimesNanoAt(unix.AT_FDCWD, target, times, unix.AT_SYMLINK_NOFOLLOW)
}

func copyEntry(parent int, name, target, display string) error {
	source, err := unix.Openat(parent, name, fileFlags, 0)
	if err != nil {
		return causedErrorf(err, "State authority entry changed or is a symlink: %s: %v", display, err)
	}
	defer unix.Close(source)
	var metadata unix.Stat_t
	if err := unix.Fstat(source, &metadata); err != nil {
		return err
	}
	switch metadata.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		if err := unix.SetNonblock(source, false); err != nil {
			return err
		}
		return copyOpenFile(source, metadata, target)
	case unix.S_IFDIR:
		if err := os.Mkdir(target, 0o700); err != nil {
			return err
		}
		names, err := dirNames(source)
		if err != nil {
			return err
		}
		if copyListHook != nil {
			copyListHook(display, names)
		}
		for _, child := range names {
			if err := copyEntry(source, child, filepath.Join(target, child), filepath.Join(display, child)); err != nil {
				return err
			}
		}
		if err := os.Chmod(target, fs.FileMode(metadata.Mode&0o777)); err != nil {
			return err
		}
		return setTimes(target, metadata)
	}
	return stateErrorf("State authority contains an unsupported object: %s", display)
}

// dirNames lists a directory through a duplicate of fd so the original stays
// usable as the base for descriptor-relative opens.
func dirNames(fd int) ([]string, error) {
	duplicate, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	directory := os.NewFile(uintptr(duplicate), "state-directory")
	defer directory.Close()
	names, err := directory.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

// copyAuthority copies an authority through descriptors, refusing symlinks at
// every level.
//
// A path-based check followed by a path-based copy lets the owner of the
// authority swap an entry for a symlink in between, which would make root
// copy an arbitrary file into the bundle.
func copyAuthority(source, target string) error {
	source, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	parent, err := openSourceParent(source)
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	var metadata unix.Stat_t
	if err := unix.Fstatat(parent, filepath.Base(source), &metadata, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return causedErrorf(err, "Unsupported authority source: %s", source)
		}
		return err
	}
	// #nosec G301 -- the staging parent inherits the process umask
	if err := os.MkdirAll(filepath.Dir(target), 0o777); err != nil {
		return err
	}
	return copyEntry(parent, filepath.Base(source), target, source)
}

// removeTree deletes a staging tree whose extracted directories may have
// restrictive modes.
func removeTree(path string) error {
	if os.RemoveAll(path) == nil {
		return nil
	}
	_ = filepath.WalkDir(path, func(item string, entry fs.DirEntry, err error) error {
		if entry != nil && entry.IsDir() {
			// #nosec G122 G302 -- private staging holds extracted directories and never admits symlink payloads.
			_ = os.Chmod(item, 0o700)
		}
		return nil
	})
	return os.RemoveAll(path)
}
