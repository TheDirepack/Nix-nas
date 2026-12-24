package desiredstate

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// Lock takes the exclusive lock next to path. An inherited descriptor must
// already be the lock file, and is not waited for.
func Lock(path string, inheritedFD int) (*os.File, error) {
	lockPath := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock")
	var lock *os.File
	var err error
	if inheritedFD >= 3 {
		syscall.CloseOnExec(inheritedFD)
		lock = os.NewFile(uintptr(inheritedFD), lockPath)
	} else {
		lock, err = os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600) // #nosec G304 G703 -- root-owned authority lock path
		if err != nil {
			return nil, err
		}
	}
	info, err := lock.Stat()
	if err == nil {
		nameInfo, lookupErr := os.Lstat(lockPath)
		if lookupErr != nil || !info.Mode().IsRegular() || !os.SameFile(info, nameInfo) {
			err = errors.New("authority lock must be the regular lock file for the selected authority")
		}
	}
	if err == nil {
		mode := syscall.LOCK_EX
		if inheritedFD >= 3 {
			mode |= syscall.LOCK_NB
		}
		for {
			err = syscall.Flock(int(lock.Fd()), mode)
			if !errors.Is(err, syscall.EINTR) {
				break
			}
		}
	}
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	return lock, nil
}
