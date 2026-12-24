// Package guard rolls a change back unless it is confirmed in time.
package guard

import "time"

const (
	completed              = "completed"
	Failed                 = "failed"
	cancelled              = "cancelled"
	collected              = "collected"
	DefaultUnit            = "nas-v2-apply-rollback"
	DefaultDirectory       = "/run/nas-control/rollback-guard"
	MinimumRollbackSeconds = 600
	applyUnit              = "nas-managed-services-reconcile.service"
	orphaned               = "orphaned-before-timer"
)

type liveUnit struct {
	IsActive    bool   `json:"isActive"`
	IsFailed    bool   `json:"isFailed"`
	LoadState   string `json:"loadState"`
	ActiveState string `json:"activeState"`
	SubState    string `json:"subState"`
	Result      string `json:"result"`
	Job         string `json:"job,omitempty"`
	Invocation  string `json:"invocationId,omitempty"`
}

func (live liveUnit) active() bool {
	return live.IsActive || live.ActiveState == "active" || live.ActiveState == "activating" ||
		live.ActiveState == "deactivating" || live.ActiveState == "reloading" || (live.Job != "" && live.Job != "0")
}

func (live liveUnit) absent() bool {
	return live.LoadState == "not-found" && live.ActiveState == "inactive" && !live.active() && !live.failed()
}

func (live liveUnit) failed() bool {
	return live.IsFailed || live.ActiveState == "failed"
}

type guardRecord struct {
	SchemaVersion          int       `json:"schemaVersion"`
	Unit                   string    `json:"unit"`
	Timer                  string    `json:"timer"`
	Service                string    `json:"service"`
	State                  string    `json:"state"`
	RollbackCommand        []string  `json:"rollbackCommand"`
	TimeoutSeconds         int       `json:"timeoutSeconds,omitempty"`
	TimerPending           bool      `json:"timerPending,omitempty"`
	RollbackTimeoutSeconds int       `json:"rollbackTimeoutSeconds,omitempty"`
	ArmedAt                string    `json:"armedAt"`
	UpdatedAt              string    `json:"updatedAt"`
	CollectedAt            string    `json:"collectedAt,omitempty"`
	Detail                 string    `json:"detail,omitempty"`
	Live                   *liveUnit `json:"live,omitempty"`
	PID                    int       `json:"pid,omitempty"`
	ExitCode               *int      `json:"exitCode,omitempty"`
	OutputTail             *string   `json:"outputTail,omitempty"`
	PriorState             string    `json:"priorState,omitempty"`
	PriorExitCode          *int      `json:"priorExitCode,omitempty"`
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }
