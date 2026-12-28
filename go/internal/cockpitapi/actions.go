package cockpitapi

import (
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// CommandRecord is one executed command in an action result.
type CommandRecord struct {
	Command    []string `json:"command"`
	ReturnCode int      `json:"returncode"`
	Stdout     string   `json:"stdout"`
	Stderr     string   `json:"stderr"`
}

// ActionResult is the outcome of RunAction.
type ActionResult struct {
	OK       bool            `json:"ok"`
	Action   string          `json:"action"`
	Commands []CommandRecord `json:"commands"`
}

// hostJobs are the appliance's own jobs that an administrator may start. The
// Cockpit page offers those whose unit is installed. The prefix keeps the names
// apart from the jobs of V2 applications.
var hostJobs = map[string]syspath.Unit{
	"nas-alert-test":              syspath.MustUnit("nas-alert-test.service"),
	"nas-backup-restore-verify":   syspath.MustUnit("nas-backup-restore-verify.service"),
	"nas-storage-manual-snapshot": syspath.MustUnit("nas-storage-manual-snapshot.service"),
	"nas-storage-manual-scrub":    syspath.MustUnit("nas-storage-manual-scrub.service"),
	"nas-storage-replication":     syspath.MustUnit("nas-storage-replication.service"),
}

// storageJobCapability returns the feature name and whether the backend
// supports the storage job, or true for jobs that do not depend on a backend.
func storageJobCapability(name string, can storageplanrule.Capabilities) (string, bool) {
	switch name {
	case "nas-storage-manual-snapshot":
		return "snapshots", can.Snapshots != ""
	case "nas-storage-manual-scrub":
		return "scrub", can.Scrub != ""
	case "nas-storage-replication":
		return "replication", can.Replication != ""
	default:
		return "", true
	}
}

// RunAction restarts the protected services, or starts a job of the appliance
// or an enabled V2 job. A job can run for hours, so only its start is awaited.
func (a *App) RunAction(name ActionName) (ActionResult, error) {
	var command []string
	var timeout int
	if name.s == protectedRestartName {
		// nas-protected-restart.service owns the flock for the restart's whole
		// lifetime. Holding it here across the synchronous start would make the
		// tokenless systemd worker fail as busy.
		if err := a.OperationFree(name.String()); err != nil {
			return ActionResult{}, busyToAPIError(err)
		}
		command, timeout = []string{"systemctl", "start", "nas-protected-restart.service"}, 1200
	} else if unit, found := hostJobs[name.s]; found {
		can, _ := storageplanrule.CapabilitiesOf(a.Cfg.StorageBackend)
		if feature, ok := storageJobCapability(name.s, can); !ok {
			return ActionResult{}, apiErrorf("The %s storage backend does not support %s", a.Cfg.StorageBackend, feature)
		}
		command, timeout = []string{"systemctl", "start", "--no-block", unit.String()}, 60
	} else {
		var owner *syspath.Unit
		for _, job := range a.managedServicesStatus().jobs {
			if job.ID.s == name.s {
				unit := job.Owner
				owner = &unit
				break
			}
		}
		if owner == nil {
			return ActionResult{}, apiErrorf("Unknown action: %s", name)
		}
		command, timeout = []string{"systemctl", "start", "--no-block", owner.String()}, 60
	}
	result, err := a.runChecked(command, nascommon.RunOptions{Timeout: seconds(timeout)})
	if err != nil {
		return ActionResult{}, err
	}
	return ActionResult{OK: true, Action: name.String(), Commands: []CommandRecord{{command, result.ReturnCode, result.Stdout, result.Stderr}}}, nil
}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// SourceResult is the output of a read-only git inspection.
type SourceResult struct {
	OK         bool   `json:"ok"`
	ReturnCode int    `json:"returncode"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
}

// SourceControl is read-only inspection of the configuration repository;
// mutations belong exclusively to nas-update.
func (a *App) SourceControl(operation SourceOperation) (SourceResult, error) {
	dir := a.Cfg.ConfigDir
	if !isDirectory(dir) {
		return SourceResult{}, apiErrorf("Configuration directory does not exist: %s", dir)
	}
	subcommand := map[string][]string{
		"status": {"status", "--short", "--branch"},
		"diff":   {"diff", "--stat"},
		"log":    {"log", "--oneline", "-20"},
	}[operation.String()]
	command := append([]string{
		"git", "--no-optional-locks",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.pager=cat",
		"-c", "log.showSignature=false",
		"-C", dir,
	}, subcommand...)
	result, err := a.run(command, nascommon.RunOptions{
		Timeout: seconds(60),
		Env: map[string]string{
			"GIT_CONFIG_NOSYSTEM": "1",
			"GIT_CONFIG_GLOBAL":   "/dev/null",
			"GIT_TERMINAL_PROMPT": "0",
		},
	})
	if err != nil {
		return SourceResult{}, err
	}
	return SourceResult{result.ReturnCode == 0, result.ReturnCode, result.Stdout, result.Stderr}, nil
}

// UpdateResult is the outcome of starting a guarded nas-update unit.
type UpdateResult struct {
	OK         bool   `json:"ok"`
	Operation  string `json:"operation"`
	Unit       string `json:"unit"`
	ReturnCode int    `json:"returncode"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
}

// UpdateControl starts a guarded nas-update unit. nas-update owns candidate
// preparation, state capture, health checks, rollback and recovery evidence.
func (a *App) UpdateControl(operation UpdateOperation) (UpdateResult, error) {
	if !isDirectory(a.Cfg.ConfigDir) {
		return UpdateResult{}, apiErrorf("Configuration directory does not exist: %s", a.Cfg.ConfigDir)
	}
	if operation.isApply() {
		status, err := a.updateStatus()
		if err != nil {
			return UpdateResult{}, err
		}
		if err := status.applyAdmission(); err != nil {
			return UpdateResult{}, err
		}
	}
	unit, err := operation.unit()
	if err != nil {
		return UpdateResult{}, err
	}
	command := []string{"systemctl", "start", "--no-block", unit.String()}
	result, err := a.runChecked(command, nascommon.RunOptions{Timeout: seconds(60)})
	if err != nil {
		return UpdateResult{}, err
	}
	return UpdateResult{true, operation.String(), unit.String(), result.ReturnCode, result.Stdout, result.Stderr}, nil
}

// UpdateKeep answers the update that waits for an administrator.
func (a *App) UpdateKeep() (UpdateResult, error) {
	result, err := a.runChecked([]string{"nas-update", "--keep"}, nascommon.RunOptions{Timeout: seconds(60)})
	if err != nil {
		return UpdateResult{}, err
	}
	return UpdateResult{true, "keep", "nas-update-apply.service", result.ReturnCode, result.Stdout, result.Stderr}, nil
}

func (a *App) Overview() (Overview, error) { return a.overview() }

// ManagedServices is the status of the V2 applications.
func (a *App) ManagedServices() ManagedStatus { return a.managedServicesStatus() }

func (a *App) Operations() (OperationsView, error) {
	return a.operationState(a.managedServicesStatus()), nil
}

func (a *App) FirstStartStatus() (PreparedStart, error) { return a.firstStartStatus() }

func (a *App) FirstStartJobStatus(id JobID) (JobStatus, error) { return a.firstStartJobStatus(id) }
