package cockpitapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

func (a *App) handleGet(_ Authorized, r *http.Request) (int, any, error) {
	switch r.RequestURI {
	case routeFirstStart:
		status, err := a.firstStartStatus()
		return 200, status, err
	case routeStorage:
		options, err := a.commandDocument([]string{a.setupEntry(), "storage-options"}, false, seconds(60), nil)
		return 200, options, err
	}
	return 404, errorBody{"Not found"}, nil
}

func (a *App) startFirstStartHTTP(request FirstStartRequest) (StartOutcome, error) {
	if a.startFirstStartFn != nil {
		return a.startFirstStartFn(request)
	}
	return a.StartFirstStart(request)
}

// poolImportSeconds allows for a pool with many disks or a log to replay.
const poolImportSeconds = 300

// poolArguments turns a request about an existing pool into the arguments of
// nas-setup, which checks the names.
func poolArguments(verb string, body []byte) ([]string, error) {
	text, err := objectBody(body)
	if err != nil {
		return nil, err
	}
	var wire struct {
		Pool          string `json:"pool"`
		Dataset       string `json:"dataset"`
		UsedElsewhere bool   `json:"usedElsewhere"`
	}
	if !decodeStrict([]byte(text), &wire) || verb == "inspect-pool" && (wire.Dataset != "" || wire.UsedElsewhere) {
		return nil, apiErrorf("The request about the pool is invalid")
	}
	arguments := []string{verb}
	if wire.Pool != "" {
		arguments = append(arguments, "--pool="+wire.Pool)
	}
	if wire.Dataset != "" {
		arguments = append(arguments, "--dataset="+wire.Dataset)
	}
	if wire.UsedElsewhere {
		arguments = append(arguments, "--used-elsewhere")
	}
	return arguments, nil
}

// Check the submitted names so the API can explain input errors without
// returning the setup subprocess's output for a request sent on stdin.
func validatePlanNames(input string) error {
	var names struct {
		Pool    string `json:"pool"`
		Dataset string `json:"dataset"`
	}
	if err := json.Unmarshal([]byte(input), &names); err != nil {
		return apiErrorf("Pool and dataset names must be text")
	}
	if names.Pool != "" && !setuprule.ValidPool(names.Pool) {
		return apiErrorf("Enter a pool name that starts with a letter. Use letters, digits, dots, underscores, colons, or hyphens, and avoid reserved ZFS names such as mirror or raidz")
	}
	if names.Dataset != "" {
		pool := names.Pool
		if pool == "" {
			pool, _, _ = strings.Cut(names.Dataset, "/")
		}
		if !setuprule.ValidPool(pool) || !setuprule.ValidDataset(names.Dataset, pool) {
			return apiErrorf("Enter a dataset below the chosen pool, such as tank/nas")
		}
	}
	return nil
}

const storageHostBusy = "A storage-host operation is still active; retry after it exits"

func (a *App) handlePost(auth Authorized, r *http.Request, body []byte) (int, any, error) {
	switch r.RequestURI {
	case routePlan:
		input, err := objectBody(body)
		if err != nil {
			return 0, nil, err
		}
		if err := validatePlanNames(input); err != nil {
			return 0, nil, err
		}
		plan, err := a.commandDocument([]string{a.setupEntry(), "create-first-start-plan", "--config", a.Cfg.FirstStartConfig}, false, seconds(60), &input)
		return 200, plan, err
	case routeInspect:
		arguments, err := poolArguments("inspect-pool", body)
		if err != nil {
			return 0, nil, err
		}
		found, err := a.commandDocument(append([]string{a.setupEntry()}, arguments...), false, seconds(poolImportSeconds), nil)
		return 200, found, err
	case routeImport:
		arguments, err := poolArguments("import-pool", body)
		if err != nil {
			return 0, nil, err
		}
		options, err := a.commandDocument(append([]string{a.setupEntry()}, arguments...), false, seconds(poolImportSeconds), nil)
		return 200, options, err
	case routeRun:
		request, err := DecodeFirstStartBody(body)
		if err != nil {
			return 0, nil, err
		}
		return a.handleRun(auth, request)
	case routeResume:
		if err := emptyBody(body); err != nil {
			return 0, nil, err
		}
		return a.handleResume(auth)
	}
	if _, err := objectBody(body); err != nil {
		return 0, nil, err
	}
	return 404, errorBody{"Not found"}, nil
}

func (a *App) handleRun(_ Authorized, request FirstStartRequest) (int, any, error) {
	if active, ok := a.readActiveSetupJob(); ok {
		saved, err := a.firstStartJobStatus(active)
		if err != nil {
			return 0, nil, err
		}
		if !saved.terminal() {
			live, err := a.firstStartWorkerLive(active)
			if err != nil {
				return 0, nil, err
			}
			if live {
				return 0, nil, statusError(409, "A first-start job is already active; resume it instead")
			}
		}
	}
	storageActive, err := a.storageHostUnitsActive()
	if err != nil {
		return 0, nil, err
	}
	if storageActive {
		return 0, nil, statusError(409, storageHostBusy)
	}
	outcome, err := a.startFirstStartHTTP(request)
	if err != nil {
		return 0, nil, err
	}
	switch {
	case outcome.submitted != nil:
		job := *outcome.submitted
		a.RevokeAllSetupCapabilities()
		capability, err := a.IssueSetupCapability(job)
		if err != nil {
			return 0, nil, err
		}
		raw, err := marshalPlain(outcome)
		if err != nil {
			return 0, nil, err
		}
		response, err := withFields(raw, field{"capability", capability.String()})
		return 200, response, err
	case outcome.complete != nil:
		a.RevokeAllSetupCapabilities()
		a.clearActiveSetupJob()
		capability, err := a.IssueCompletedSetupCapability(*outcome.complete)
		if err != nil {
			return 0, nil, err
		}
		response, err := withFields(outcome.complete.raw, field{"capability", capability.String()})
		return 200, response, err
	}
	return 0, nil, errors.New("first-start produced no outcome")
}

// liveJobStatus reads the job's report and marks a job whose worker is gone as
// failed. The report and the manual-recovery state on disk stay untouched;
// Retry still rechecks worker, storage and journal safety.
func (a *App) liveJobStatus(job JobID) (JobStatus, error) {
	status, err := a.firstStartJobStatus(job)
	if err != nil || status.terminal() {
		return status, err
	}
	live, err := a.firstStartWorkerLive(job)
	if err != nil || live {
		return status, err
	}
	// The worker may have finished between the two reads.
	status, err = a.firstStartJobStatus(job)
	if err != nil || status.terminal() {
		return status, err
	}
	storageActive, err := a.storageHostUnitsActive()
	if err != nil {
		return JobStatus{}, err
	}
	if storageActive {
		return JobStatus{}, statusError(409, storageHostBusy)
	}
	return status.merge(
		field{"status", "failed"}, field{"previousStatus", status.Status},
		field{"message", "The setup worker stopped before reporting completion. " +
			"Review the setup journal and any manual-recovery requirements before retrying."},
	)
}

func (a *App) handleResume(_ Authorized) (int, any, error) {
	job, ok := a.readActiveSetupJob()
	if !ok {
		status, err := a.firstStartStatus()
		if err != nil || !status.Complete() {
			return 404, errorBody{"No resumable setup state"}, nil
		}
		a.RevokeAllSetupCapabilities()
		capability, err := a.IssueCompletedSetupCapability(status)
		if err != nil {
			return 0, nil, err
		}
		response, err := withFields(status.raw, field{"capability", capability.String()})
		return 200, response, err
	}
	status, err := a.liveJobStatus(job)
	if errors.Is(err, errJobMalformed) {
		a.clearActiveSetupJob()
		a.RevokeJobCapabilities(job)
		return 404, errorBody{"No active setup job"}, nil
	}
	if err != nil {
		// A live worker may still own the job, so keep its record.
		return 0, nil, err
	}
	a.RevokeJobCapabilities(job)
	capability, err := a.IssueSetupCapability(job)
	if err != nil {
		return 0, nil, err
	}
	response, err := withFields(status.raw, field{"capability", capability.String()})
	return 200, response, err
}

func (a *App) handleReboot(_ Authorized, authority RebootAuthority) (int, any, error) {
	result, err := a.reboot(authority)
	if err != nil {
		return 0, nil, err
	}
	a.RevokeAllSetupCapabilities()
	a.clearActiveSetupJob()
	return 200, result, nil
}
