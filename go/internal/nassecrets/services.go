// +gobra

package nassecrets

import (
	"context"
	"net/http"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/txn"
)

// @ requires ctx != nil && acc(a.Inv(), _)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _) && args[i] != nil && args[i].ArgValid()
func (a *App) systemctl(ctx context.Context, args ...cmdexec.Arg) bool {
	// @ unfold acc(a.Inv(), _)
	list := []cmdexec.Arg(args)
	res, err := a.R.RunRoot(ctx, cmdexec.Root(cmdexec.Systemctl, list...).Stderr(cmdexec.Inherit))
	return err == nil && res.OK()
}

// @ requires forall i int :: { &flags[i] } 0 <= i && i < len(flags) ==> acc(&flags[i], _)
// @ requires forall i int :: { &units[i] } 0 <= i && i < len(units) ==> acc(&units[i], _)
// @ ensures forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i]) && args[i] != nil && args[i].ArgValid()
// @ ensures len(args) == 1 + len(flags) + len(units)
// @ decreases
func unitArgs(verb string, flags []string, units ...syspath.Unit) (args []cmdexec.Arg) {
	args = []cmdexec.Arg{cmdexec.Word(verb)}
	// @ invariant forall i int :: { &flags[i] } 0 <= i && i < len(flags) ==> acc(&flags[i], _)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i]) && args[i] != nil && args[i].ArgValid()
	// @ invariant len(flags) > 0 ==> 0 <= k && k <= len(flags) && len(args) == 1 + k
	// @ invariant len(flags) == 0 ==> len(args) == 1
	// @ decreases len(flags) - k
	for _, f := range flags /*@ with k @*/ {
		args = append( /*@ perm(1/2), @*/ args, cmdexec.Word(f))
	}
	// @ invariant 0 <= i && i <= len(units)
	// @ invariant forall j int :: { &units[j] } 0 <= j && j < len(units) ==> acc(&units[j], _)
	// @ invariant forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j]) && args[j] != nil && args[j].ArgValid()
	// @ invariant len(args) == 1 + len(flags) + i
	// @ decreases len(units) - i
	for i := 0; i < len(units); i++ {
		args = append( /*@ perm(1/2), @*/ args, units[i])
	}
	return args
}

// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) startSetupUnits(ctx context.Context) error {
	ignore := []string{"--job-mode=ignore-dependencies"}
	if !a.systemctl(ctx, unitArgs("start", nil, unitPostgres)...) ||
		!a.systemctl(ctx, unitArgs("start", nil, unitAuthentikMig)...) ||
		!a.systemctl(ctx, unitArgs("start", ignore, unitAuthentik)...) ||
		!a.systemctl(ctx, unitArgs("start", ignore, unitAuthentikWorker)...) ||
		!a.systemctl(ctx, unitArgs("start", ignore, unitCaddy)...) {
		return fail(ExitServiceStart, "Setup identity services failed to start; inspect systemctl --failed.")
	}
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) startRuntimeUnits(ctx context.Context) error {
	// @ unfold acc(a.Inv(), _)
	if !a.systemctl(ctx, unitArgs("try-restart", nil, unitAuthentikWorker, unitAuthentik)...) {
		return fail(ExitServiceStart, "Authentik failed to restart with the KeePassXC environment; inspect systemctl --failed.")
	}
	// The target wants the outpost; confirm it is running before commit.
	if !a.systemctl(ctx, cmdexec.Word("start"), a.S.ProtectedTarget) {
		return fail(ExitServiceStart, "Protected service target failed to start; inspect systemctl --failed.")
	}
	return nil
}

// @ requires ctx != nil && acc(a.Inv(), _)
func (a *App) verifyIdentityUnits(ctx context.Context) error {
	// @ openDupPkgInv
	// @ invariant acc(a.Inv(), _)
	// @ invariant forall i int :: { &identityUnits[i] } 0 <= i && i < len(identityUnits) ==> acc(&identityUnits[i], _)
	for _, u := range identityUnits {
		if a.rootOK(ctx, cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("is-failed"), cmdexec.Word("--quiet"), u)) {
			return fail(ExitServiceFailed, "Protected service entered the failed state: %s", u)
		}
	}
	if err := a.waitReady(ctx); err != nil {
		return err
	}
	// @ invariant acc(a.Inv(), _)
	// @ invariant forall i int :: { &identityUnits[i] } 0 <= i && i < len(identityUnits) ==> acc(&identityUnits[i], _)
	for _, u := range identityUnits {
		if !a.rootOK(ctx, cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("is-active"), cmdexec.Word("--quiet"), u)) {
			return fail(ExitNotActive, "Protected service is not active after readiness validation: %s", u)
		}
	}
	return nil
}

// @ requires ctx != nil && acc(v.ro(), _) && acc(v.postMem(), _) && swapped != nil
// @ preserves swapped.Token()
func (v *activation) startServices(ctx context.Context, swapped *txn.Swapped) error {
	// @ unfold acc(v.ro(), _)
	// @ unfold acc(v.postMem(), _)
	a := v.a
	if v.post != nil {
		if err := v.post.linkUnlockedEnvironment(ctx, a, swapped /*@, v.mode @*/); err != nil {
			return err
		}
	}
	if !a.systemctl(ctx, unitArgs("reset-failed", nil, unitPostgres, unitPostgresSetup, unitAuthentikMig, unitAuthentikWorker, unitAuthentik, unitCaddy)...) {
		return fail(ExitFailure, "systemctl reset-failed failed.")
	}
	// The protected target wants the V2 reconcile, which queues every
	// expected V2 unit; workload outcomes belong to V2 status, not this
	// transaction.
	switch v.mode.(type) {
	case SetupMode:
		if err := a.startSetupUnits(ctx); err != nil {
			return err
		}
	case RuntimeMode:
		if err := a.startRuntimeUnits(ctx); err != nil {
			return err
		}
	}
	if err := a.verifyIdentityUnits(ctx); err != nil {
		return err
	}
	if _, ok := v.mode.(RuntimeMode); ok {
		// Restarting Authentik stops its required outpost; the boot target
		// does not pull it back in during runtime activation.
		if !a.systemctl(ctx, unitArgs("start", nil, unitOutpost)...) {
			return fail(ExitServiceStart, "Authentik proxy outpost failed to restart after activation.")
		}
	}
	return nil
}

// ReadinessWindow bounds the Authentik API readiness probe.
var ReadinessWindow = 90 * time.Second

// @ trusted
// @ requires acc(a.Inv(), _)
// @ decreases _
func (a *App) waitReady(ctx context.Context) (err error) {
	deadline := time.Now().Add(ReadinessWindow)
	probeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	client := a.HTTP
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
probe:
	for range 91 {
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, a.S.AuthentikReadyURL.String(), nil)
		if err != nil {
			return fail(ExitNotReady, "Authentik readiness probe could not be built.")
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode < 400 {
				return nil
			}
		}
		select {
		case <-probeCtx.Done():
			break probe
		case <-time.After(time.Second):
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if a.rootOK(ctx, cmdexec.Root(cmdexec.Systemctl, cmdexec.Word("is-failed"), cmdexec.Word("--quiet"), unitAuthentik)) {
		return fail(ExitServiceFailed, "Authentik failed while waiting for API readiness.")
	}
	if time.Now().After(deadline) {
		return fail(ExitNotReady, "Authentik remained active but did not become API-ready within %d seconds.", int(ReadinessWindow.Seconds()))
	}
	return fail(ExitNotReady, "Authentik readiness probe failed after repeated attempts.")
}
