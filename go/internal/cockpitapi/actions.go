package cockpitapi

import (
	"encoding/json"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// managedApplyTimeout is the apply budget plus a margin; 330 seconds when
// the budget is unavailable.
func (a *App) managedApplyTimeout() int {
	const fallback = 330
	result, err := a.run([]string{
		a.Cfg.V2Bin, "apply-budget", "--desired", a.Cfg.V2Authority,
		"--state", "/run/nas-control/systemd-reconciled.json",
	}, nascommon.RunOptions{Timeout: seconds(30)})
	if err != nil || result.ReturnCode != 0 {
		return fallback
	}
	var budget struct {
		TransactionSeconds *int `json:"transactionSeconds"`
	}
	if json.Unmarshal([]byte(result.Stdout), &budget) != nil || budget.TransactionSeconds == nil || *budget.TransactionSeconds < 0 {
		return fallback
	}
	return *budget.TransactionSeconds + 30
}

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
// Cockpit page offers those whose unit is installed.
var hostJobs = map[string]syspath.Unit{
	"backups":               syspath.MustUnit("restic-backups-nas-boot-system.service"),
	"backup-restore-verify": syspath.MustUnit("nas-backup-restore-verify.service"),
	"zfs-manual-snapshot":   syspath.MustUnit("nas-zfs-manual-snapshot.service"),
	"zfs-manual-scrub":      syspath.MustUnit("nas-zfs-manual-scrub.service"),
	"zfs-replication":       syspath.MustUnit("nas-syncoid.service"),
}

// RunAction restarts the protected services, or starts a job of the appliance
// or an enabled V2 job. A job can run for hours, so only its start is awaited.
func (a *App) RunAction(name ActionName) (ActionResult, error) {
	var command []string
	var timeout int
	if name.s == protectedRestartName {
		// nas-protected-restart.service owns the flock for the restart's whole
		// lifetime. Holding it here across the synchronous start would make the
		// tokenless systemd worker fail as busy; admission is advisory only.
		if _, err := a.ReserveOperation(name.String(), protectedRestartConflicts); err != nil {
			return ActionResult{}, busyToAPIError(err)
		}
		command, timeout = []string{"systemctl", "start", "nas-protected-restart.service"}, 300
	} else if unit, found := hostJobs[name.s]; found {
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

// SetManagedService changes one V2 service's mode under the policy lock.
func (a *App) SetManagedService(service ServiceID, mode ServiceMode) (json.RawMessage, error) {
	command := []string{"nas-managed-services-control", "set", service.String(), mode.String()}
	var result nascommon.CommandResult
	err := a.WithOperation("managed-service-policy", []string{"runtime"}, func(active oplock.ActiveOperation) error {
		var runErr error
		result, runErr = a.run(command, nascommon.RunOptions{
			Timeout: seconds(a.managedApplyTimeout() + 30),
			Env:     map[string]string{oplock.CoordinationTokenEnv: active.CoordinationToken},
		})
		return runErr
	})
	if err != nil {
		return nil, busyToAPIError(err)
	}
	if result.ReturnCode != 0 {
		return nil, a.operationError(command, result)
	}
	if !isJSONObject([]byte(result.Stdout)) {
		return nil, apiErrorf("Managed Services V2 control returned invalid JSON")
	}
	return json.RawMessage(result.Stdout), nil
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

func (a *App) Overview() (Overview, error) { return a.overview() }

func (a *App) Operations() (OperationsView, error) {
	return a.operationState(a.managedServicesStatus()), nil
}

func (a *App) FirstStartStatus() (PreparedStart, error) { return a.firstStartStatus() }

func (a *App) FirstStartJobStatus(id JobID) (JobStatus, error) { return a.firstStartJobStatus(id) }
