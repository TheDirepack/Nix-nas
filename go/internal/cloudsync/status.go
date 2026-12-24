package cloudsync

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
)

// Status is what is known about the last run of one task.
type Status struct {
	Name string
	// Current is Yes for a recent success, No for a problem and Unknown while
	// no run has ended.
	Current backuprule.Evidence
	// Old means that the last run succeeded, but too long ago.
	Old    bool
	Detail string
}

// ReadStatus reports every task. No policy means that there is none.
func ReadStatus(policyPath string, now time.Time) ([]Status, error) {
	policy, err := LoadPolicy(policyPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var result []Status
	for _, name := range slices.Sorted(maps.Keys(policy.Tasks)) {
		task := policy.Tasks[name]
		record, pending := policy.runs(name).Last()
		result = append(result, taskStatus(name, task, record, pending, now))
	}
	return result, nil
}

func taskStatus(name string, task Task, record *backupstatus.Record, pending *backupstatus.Attempt, now time.Time) Status {
	status := Status{Name: name}
	if pending != nil {
		status.Detail = "a run that started at " + pending.StartedAt + " has no result yet"
		if started, err := time.Parse(time.RFC3339, pending.StartedAt); err != nil || now.Sub(started) > task.maxAge() {
			status.Current = backuprule.No
		}
		return status
	}
	status.Current = backupstatus.Current(record, nil, now, task.maxAge())
	switch {
	case record == nil:
		status.Detail = "no run has ended yet"
	case record.Result == "success":
		status.Detail = "the last run succeeded at " + record.FinishedAt
		status.Old = status.Current != backuprule.Yes
		if status.Old {
			status.Detail += fmt.Sprintf(", more than %d days ago", task.MaxAgeDays)
		}
	default:
		status.Detail = "the last run failed at " + record.FinishedAt + ". Read journalctl -u nas-cloud-sync-" + name
		code, err := strconv.Atoi(record.ExitStatus)
		if reason := refusals[code]; err == nil && reason != "" {
			status.Detail = "the last run was refused at " + record.FinishedAt + ". " + reason
		}
	}
	return status
}
