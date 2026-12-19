// Package privfile is the one reader of files that carry secrets or
// privileged requests. The checks run on the descriptor that is read, so a
// path swapped after the check cannot change what is read.
package privfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Problem names the first check a file failed.
type Problem int

const (
	// CannotOpen covers a missing file, a symlink and any other open failure.
	CannotOpen Problem = iota
	CannotStat
	NotRegular
	// UntrustedParent means the directory holding the file is owned by
	// neither root nor the required user, or is writable by group or other.
	UntrustedParent
	// GroupOrOther means the mode grants anything to group or other.
	GroupOrOther
	// WrongOwner means the owner is not the required uid.
	WrongOwner
)

// Error reports a rejected file.
type Error struct {
	Problem Problem
	Path    string
	Err     error
}

func (e *Error) Error() string {
	switch e.Problem {
	case CannotOpen:
		return fmt.Sprintf("unable to open %s without following symlinks: %v", e.Path, e.Err)
	case CannotStat:
		return fmt.Sprintf("unable to inspect %s: %v", e.Path, e.Err)
	case NotRegular:
		return fmt.Sprintf("%s is not a regular file", e.Path)
	case UntrustedParent:
		return fmt.Sprintf("the directory of %s must be owned by root or its owner and not writable by group or other", e.Path)
	case GroupOrOther:
		return fmt.Sprintf("%s must not be accessible by group or other users", e.Path)
	case WrongOwner:
		return fmt.Sprintf("%s is not owned by the required user", e.Path)
	default:
		return fmt.Sprintf("%s is not owned by the required user", e.Path)
	}
}

func (e *Error) Unwrap() error { return e.Err }

// Open opens path without following a symlink in its last component and returns it only when the
// descriptor is a regular file owned by owner whose mode grants nothing to
// group or other. A root caller passes 0, so an unprivileged writer cannot
// substitute the contents; any other caller passes its own uid.
func Open(path string, owner int) (*os.File, error) {
	// Parent components may be root-owned symlinks (the activated secret tree),
	// so only the directory that holds the file is vetted, and the final
	// component is opened relative to that descriptor.
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &Error{CannotOpen, path, err}
	}
	defer unix.Close(dirFD)
	var parent unix.Stat_t
	if err := unix.Fstat(dirFD, &parent); err != nil {
		return nil, &Error{CannotStat, path, err}
	}
	if (parent.Uid != 0 && int64(parent.Uid) != int64(owner)) || parent.Mode&0o022 != 0 {
		return nil, &Error{UntrustedParent, path, nil}
	}
	fd, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, &Error{CannotOpen, path, err}
	}
	file := os.NewFile(uintptr(fd), path) // #nosec G115 -- open succeeded
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = file.Close()
		return nil, &Error{CannotStat, path, err}
	}
	var problem *Error
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		problem = &Error{NotRegular, path, nil}
	case st.Mode&0o077 != 0:
		problem = &Error{GroupOrOther, path, nil}
	case int64(st.Uid) != int64(owner):
		problem = &Error{WrongOwner, path, nil}
	}
	if problem != nil {
		_ = file.Close()
		return nil, problem
	}
	return file, nil
}

// ProblemOf reports which check err failed, or false for any other error.
func ProblemOf(err error) (Problem, bool) {
	var target *Error
	if errors.As(err, &target) {
		return target.Problem, true
	}
	return 0, false
}
