package txn

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// TargetState is a stable observation of the protected target.
type TargetState int

// Stable target states.
const (
	TargetActive TargetState = iota
	TargetInactive
	TargetFailed
)

// @ requires ctx != nil && sd != nil && acc(sd.Mem(), _)
// @ ensures acc(sd.Mem(), _)
// @ ensures err == nil ==> (res == TargetActive || res == TargetInactive || res == TargetFailed)
func observeTarget(ctx context.Context, sd Systemd, t syspath.Target, log io.Writer) (res TargetState, err error) {
	out, err := sd.Show(ctx, t)
	if err != nil {
		return 0, report(log, "protected target status is unavailable")
	}
	load, active, job := "", "", "unavailable"
	lines := strings.Split(out, "\n")
	// @ invariant forall j int :: { &lines[j] } 0 <= j && j < len(lines) ==> acc(&lines[j])
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "LoadState="):
			load = strings.TrimPrefix(line, "LoadState=")
		case strings.HasPrefix(line, "ActiveState="):
			active = strings.TrimPrefix(line, "ActiveState=")
		case strings.HasPrefix(line, "Job="):
			job = strings.TrimPrefix(line, "Job=")
		}
	}
	if load == "loaded" && job == "" {
		// @ assert load == "loaded" && job == ""
		switch active {
		case "active":
			return TargetActive, nil
		case "inactive":
			return TargetInactive, nil
		case "failed":
			return TargetFailed, nil
		}
	}
	return 0, report(log, fmt.Sprintf("protected target has no stable loaded state (load=%s, active=%s, job=%s)", load, active, job))
}

// StopProtectedTarget stops the protected target and every ConsistsOf member
// with an irreversible stop job, then waits for each unit to reach an exact
// stopped state (inactive or failed). It returns the members that were
// stopped. This is the shared implementation used by the secret transaction
// and by nas-secrets stop.
//
// @ requires ctx != nil && sd != nil && acc(sd.Mem(), _)
// @ ensures acc(sd.Mem(), _)
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i])
func StopProtectedTarget(ctx context.Context, sd Systemd, t syspath.Target, log io.Writer) (res []syspath.Member, err error) {
	stopErr := sd.Stop(ctx, t)
	// Neither stop success nor a failed status query proves consumers stopped.
	state, err := observeTarget(ctx, sd, t, log)
	if err != nil {
		return nil, err
	}
	if state != TargetInactive && state != TargetFailed {
		return nil, report(log, fmt.Sprintf("protected target remains active after stop (status %v)", stopErr))
	}
	if stopErr != nil {
		_ = report(log, fmt.Sprintf("protected target reported a stop error but reached a stopped state: %v", stopErr))
	}
	members, err := sd.Members(ctx, t)
	if err != nil {
		return nil, report(log, fmt.Sprintf("unable to list members of %s: %v", t, err))
	}
	stopFailed := false
	// @ invariant 0 <= i && i <= len(members)
	// @ invariant acc(sd.Mem(), _)
	// @ invariant forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
	// @ decreases len(members) - i
	for i := 0; i < len(members); i++ {
		if err := sd.StopUnit(ctx, members[i]); err != nil {
			_ = report(log, fmt.Sprintf("stopping protected member %s failed: %v", members[i], err))
			stopFailed = true
		}
	}
	stopped := true
	// @ invariant 0 <= i && i <= len(members)
	// @ invariant acc(sd.Mem(), _)
	// @ invariant forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
	// @ decreases len(members) - i
	for i := 0; i < len(members); i++ {
		state, err := sd.MemberActiveState(ctx, members[i])
		if err != nil {
			_ = report(log, fmt.Sprintf("unable to read state of protected member %s: %v", members[i], err))
			stopped = false
			continue
		}
		if state != "inactive" && state != "failed" {
			_ = report(log, fmt.Sprintf("protected member %s is %s, not stopped", members[i], state))
			stopped = false
		}
	}
	if !stopped {
		if stopFailed {
			_ = report(log, "stopping protected members exited with an error")
		}
		return nil, report(log, "protected members did not reach a stopped state")
	}
	return members, nil
}

// @ pred (c *core) stopConfirmed() { true }

// @ requires ctx != nil && sd != nil && acc(sd.Mem(), _)
// @ requires forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
// @ ensures acc(sd.Mem(), _)
func membersStopped(ctx context.Context, sd Systemd, members []syspath.Member, log io.Writer) error {
	// @ invariant 0 <= i && i <= len(members)
	// @ invariant acc(sd.Mem(), _)
	// @ invariant forall j int :: { &members[j] } 0 <= j && j < len(members) ==> acc(&members[j])
	// @ decreases len(members) - i
	for i := 0; i < len(members); i++ {
		state, err := sd.MemberActiveState(ctx, members[i])
		if err != nil || (state != "inactive" && state != "failed") {
			return report(log, fmt.Sprintf("protected member %s is not stopped", members[i]))
		}
	}
	return nil
}
