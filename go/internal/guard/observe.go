package guard

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/guardrule"
)

type observation struct {
	Timer     liveUnit `json:"timerLive"`
	Service   liveUnit `json:"-"`
	ApplyLive bool     `json:"applyInvocationActive"`
	Condition string   `json:"condition"`
}

func (guard Guard) observe(ctx context.Context, record *guardRecord) (observation, error) {
	var observed observation
	var err error
	observed.Timer, err = guard.describe(ctx, guard.timer())
	if err != nil {
		return observed, err
	}
	observed.Service, err = guard.describe(ctx, guard.service())
	if err != nil {
		return observed, err
	}
	if record == nil || record.State != guardrule.RollbackArmed {
		return observed, nil
	}
	if suffix, managed := strings.CutPrefix(guard.unit, DefaultUnit+"-"); managed && len(suffix) == 12 {
		owner, err := guard.describe(ctx, applyUnit)
		if err != nil {
			return observed, err
		}
		invocation := strings.ReplaceAll(owner.Invocation, "-", "")
		observed.ApplyLive = owner.active() && len(invocation) == 32 && strings.HasPrefix(invocation, suffix)
		if owner.active() && len(invocation) != 32 {
			observed.Condition = "apply-owner-unknown"
			return observed, nil
		}
	}
	armedAt, parsed := time.Parse(time.RFC3339Nano, record.ArmedAt)
	budgetValid := parsed == nil && record.TimeoutSeconds > 0 && int64(record.TimeoutSeconds) <= math.MaxInt64/int64(time.Second)-30
	switch {
	case observed.Service.active() || observed.Service.failed():
		observed.Condition = "rollback-service-present"
	case record.TimerPending && observed.Timer.absent() && observed.Service.absent() && !observed.ApplyLive:
		observed.Condition = orphaned
	case budgetValid && !time.Now().Before(armedAt.Add(time.Duration(record.TimeoutSeconds)*time.Second)):
		observed.Condition = "deadline-exceeded"
	case budgetValid && observed.ApplyLive && observed.Timer.active():
		observed.Condition = "apply-within-budget"
	case observed.Timer.active():
		observed.Condition = "timer-armed"
	default:
		observed.Condition = "timer-unconfirmed"
	}
	return observed, nil
}
