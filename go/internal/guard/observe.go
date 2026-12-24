package guard

import (
	"context"
	"github.com/TheDirepack/Nix-nas/go/internal/applyrule"
	"math"
	"strings"
	"time"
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
	if record == nil || record.State != applyrule.RollbackArmed {
		return observed, nil
	}
	facts := applyrule.Armed{
		TimerPending: record.TimerPending, TimerActive: observed.Timer.active(), TimerAbsent: observed.Timer.absent(),
		ServiceBusy: observed.Service.active() || observed.Service.failed(), ServiceAbsent: observed.Service.absent(),
	}
	if suffix, managed := strings.CutPrefix(guard.unit, DefaultUnit+"-"); managed && len(suffix) == 12 {
		owner, err := guard.describe(ctx, applyUnit)
		if err != nil {
			return observed, err
		}
		invocation := strings.ReplaceAll(owner.Invocation, "-", "")
		observed.ApplyLive = owner.active() && len(invocation) == 32 && strings.HasPrefix(invocation, suffix)
		facts.OwnerUnknown = owner.active() && len(invocation) != 32
	}
	armedAt, parsed := time.Parse(time.RFC3339Nano, record.ArmedAt)
	facts.ApplyLive = observed.ApplyLive
	facts.BudgetValid = parsed == nil && record.TimeoutSeconds > 0 && int64(record.TimeoutSeconds) <= math.MaxInt64/int64(time.Second)-30
	facts.DeadlinePassed = facts.BudgetValid && !time.Now().Before(armedAt.Add(time.Duration(record.TimeoutSeconds)*time.Second))
	observed.Condition = applyrule.GuardCondition(facts)
	return observed, nil
}
