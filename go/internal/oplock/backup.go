package oplock

import (
	"context"
	"fmt"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/oplockrule"
)

// A backup holds this lock shared while it runs. An operation that excludes a
// backup holds it exclusively, after the operation lock. The backup itself does
// not hold the operation lock, because an upload can take hours, and because
// its export of the control state needs that lock.

// backupPoll is the pause between two attempts to get a lock.
var backupPoll = time.Second

// lockBoth takes the operation lock and, when the classes exclude a backup,
// the backup lock. It never waits for a backup while it holds the operation
// lock: the export of the control state inside that backup waits for it.
func lockBoth(action string, classes []string, options Options) (file, backup *os.File, err error) {
	excludes := oplockrule.ExcludesBackup(classes, options.OnlyReads)
	deadline := time.Now().Add(options.WaitForBackup)
	noticed := false
	for {
		if file, err = lockOperation(action, options.Blocking); err != nil {
			return nil, nil, err
		}
		if !excludes {
			return file, nil, nil
		}
		if backup, err = tryBackup(syscall.LOCK_EX); err == nil {
			return file, backup, nil
		}
		unlock(file)
		_ = file.Close()
		if !isWouldBlock(err) {
			return nil, nil, err
		}
		if !options.Blocking && !time.Now().Before(deadline) {
			if options.WaitForBackup > 0 {
				return nil, nil, busy("A backup still runs after %s; %s was not started", options.WaitForBackup, action)
			}
			return nil, nil, busy("A backup runs, which conflicts with %s", action)
		}
		if !noticed && options.Notice != nil {
			options.Notice(fmt.Sprintf("Waiting for the running backup before %s", action))
		}
		noticed = true
		time.Sleep(backupPoll)
	}
}

func lockOperation(action string, blocking bool) (*os.File, error) {
	file, err := openLock()
	if err != nil {
		return nil, err
	}
	flags := syscall.LOCK_EX | syscall.LOCK_NB
	if blocking {
		flags = syscall.LOCK_EX
	}
	err = lockFile(file, flags)
	for attempt := 1; isWouldBlock(err) && attempt < acquireAttempts; attempt++ {
		time.Sleep(acquireDelay)
		err = lockFile(file, flags)
	}
	if err != nil {
		_ = file.Close()
		if isWouldBlock(err) {
			return nil, busy("Another privileged operation conflicts with %s", action)
		}
		return nil, err
	}
	return file, nil
}

func tryBackup(mode int) (*os.File, error) {
	file, err := openLockFile(backupLockName)
	if err != nil {
		return nil, err
	}
	if err := flock(file, mode|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func closeBackup(file *os.File) {
	if file != nil {
		unlock(file)
		_ = file.Close()
	}
}

// HoldForBackup waits until no operation excludes a backup, and returns the
// lock that keeps them out. The file stays open across an exec, so the program
// that this process becomes holds the lock until it ends.
func HoldForBackup(ctx context.Context, notice func(message string)) (*os.File, error) {
	noticed := false
	for {
		file, err := tryBackup(syscall.LOCK_SH)
		if err == nil {
			_, err = unix.FcntlInt(file.Fd(), unix.F_SETFD, 0)
			if err != nil {
				_ = file.Close()
				return nil, err
			}
			return file, nil
		}
		if !isWouldBlock(err) {
			return nil, err
		}
		if !noticed {
			notice("Waiting for a running update, restore or setup before the backup")
			noticed = true
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backupPoll):
		}
	}
}
