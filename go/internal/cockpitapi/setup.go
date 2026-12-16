package cockpitapi

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

func (a *App) firstStartWorkerLive(job JobID) (bool, error) {
	if a.firstStartWorkerLiveFn != nil {
		return a.firstStartWorkerLiveFn(job)
	}
	unavailable := statusError(503, "Unable to verify whether the first-start worker is still running")
	unit := "nas-first-start-" + job.String() + ".service"
	result, err := a.run([]string{"systemctl", "show", "--property=Id,LoadState,ActiveState", unit}, nascommon.RunOptions{Timeout: seconds(10)})
	if err != nil {
		return false, unavailable
	}
	// systemd reports an absent or collected unit as a successful query with
	// LoadState=not-found. A nonzero exit is a bus, permission, name or timeout
	// failure and does not establish that the unit is gone.
	if result.ReturnCode != 0 {
		return false, unavailable
	}
	state, ok := nascommon.ParseSystemdShow(result.Stdout)[unit]
	if !ok {
		return false, statusError(503, "First-start worker state is unavailable")
	}
	active, load := state["ActiveState"], state["LoadState"]
	switch {
	case (active == "active" || active == "activating" || active == "reloading" || active == "deactivating") && load == "loaded":
		return true, nil
	case (active == "inactive" || active == "failed") && (load == "loaded" || load == "not-found"):
		return false, nil
	}
	return false, statusError(503, "First-start worker state is indeterminate")
}

// storageHostUnitsActive blocks replacement while detached storage units or
// their queued jobs remain. Unfiltered list-units includes units with pending
// jobs; separate state-filtered and job queries could both miss a job that
// starts between them.
func (a *App) storageHostUnitsActive() (bool, error) {
	if a.storageHostActiveFn != nil {
		return a.storageHostActiveFn()
	}
	unavailable := statusError(503, "Unable to verify whether storage-host work is still active")
	result, err := a.run([]string{"systemctl", "list-units", "--plain", "--no-legend", "--no-pager", "nas-storage-host-*.service"}, nascommon.RunOptions{Timeout: seconds(10)})
	if err != nil || result.ReturnCode != 0 {
		return false, unavailable
	}
	return strings.TrimSpace(result.Stdout) != "", nil
}

// submissionGuard claims HTTP setup and tracking transitions without
// reserving the worker's appliance lock. The returned function releases it.
func (a *App) submissionGuard() (func(), error) {
	busy := statusError(409, "Another setup request is in progress; resume the active job")
	if !a.submissionMu.TryLock() {
		return nil, busy
	}
	release := func() { a.submissionMu.Unlock() }
	root := filepath.Dir(a.Cfg.SetupActiveJob)
	if err := os.MkdirAll(root, 0o700); err != nil {
		release()
		return nil, err
	}
	// #nosec G302 -- root is the private submission directory.
	if err := os.Chmod(root, 0o700); err != nil {
		release()
		return nil, err
	}
	// #nosec G304 -- the fixed lock name is inside the private submission root and opened without following links.
	lock, err := os.OpenFile(filepath.Join(root, ".submission.lock"), os.O_RDWR|os.O_CREATE|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		release()
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lock.Close()
		release()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, busy
		}
		return nil, err
	}
	return func() { _ = lock.Close(); release() }, nil
}

func (a *App) systemctlReboot() error {
	result, err := a.run([]string{"systemctl", "reboot"}, nascommon.RunOptions{Timeout: seconds(30)})
	if err != nil {
		return err
	}
	if result.ReturnCode != 0 {
		return apiErrorf("Unable to schedule the reboot")
	}
	return nil
}

// RebootResult is the reboot acknowledgement.
type RebootResult struct {
	Rebooting bool `json:"rebooting"`
}

// reboot schedules a reboot once setup has completed. A job authority also
// requires that job to be complete; a completed-plan authority requires the
// durable completed state.
func (a *App) reboot(authority RebootAuthority) (RebootResult, error) {
	if !a.setupComplete() {
		if authority.completed {
			return RebootResult{}, statusError(401, "Completed setup state is no longer valid")
		}
		return RebootResult{}, apiErrorf("Reboot is only offered after first-start setup completes")
	}
	if !authority.completed {
		status, err := a.firstStartJobStatus(authority.job)
		if err != nil {
			return RebootResult{}, err
		}
		if !isCompleteStatus(status.Status) {
			return RebootResult{}, apiErrorf("A completed first-start job is required to reboot")
		}
	}
	if err := a.systemctlReboot(); err != nil {
		return RebootResult{}, err
	}
	return RebootResult{true}, nil
}
