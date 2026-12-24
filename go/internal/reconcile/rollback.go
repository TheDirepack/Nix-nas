package reconcile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/reconcilerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

func restoreReconcileState(path string, initial []byte) error {
	current, err := statefile.Read(path, false)
	if err != nil || bytes.Equal(current, initial) {
		return err
	}
	if initial == nil {
		return statefile.Remove(path)
	}
	return statefile.WritePrivate(path, initial)
}

func (tx *transaction) restoreLinks(ctx context.Context) error {
	err := errors.Join(tx.systemd.updateLinks(tx.liveSystemd), tx.quadlet.updateLinks(tx.liveQuadlet))
	if err == nil && tx.topologyChanged {
		err = tx.systemctl.Checked(ctx, unitplan.DefaultTimeout, "daemon-reload")
	}
	return err
}

func recordRollbackFailure(failures *[]error, err error) {
	if err != nil {
		*failures = append(*failures, err)
	}
}

func (tx *transaction) rollback(ctx context.Context, args Args, original error) error {
	// A signaled reconcile still restores its snapshot before it exits.
	ctx = context.WithoutCancel(ctx)
	var failures []error
	if len(tx.activated) != 0 {
		recordRollbackFailure(&failures, tx.detectDependencyStarts(ctx, false))
	}
	linksErr := tx.restoreLinks(ctx)
	recordRollbackFailure(&failures, linksErr)
	if linksErr == nil {
		for _, unit := range tx.activated.Without(tx.disrupted).Sorted() {
			if reconcilerule.Running(tx.initial[unit]) {
				recordRollbackFailure(&failures, tx.systemctl.Checked(ctx, tx.timeout, "restart", unit))
			}
		}
	}
	for _, unit := range slices.Sorted(maps.Keys(tx.initial)) {
		if tx.disrupted[unit] {
			continue
		}
		now := unitState(ctx, tx.systemctl, unit)
		var err error
		switch reconcilerule.Restore(tx.initial[unit], now, tx.activated[unit], linksErr == nil) {
		case reconcilerule.StepNone: // the unit is as before
		case reconcilerule.StepStart:
			err = tx.systemctl.Checked(ctx, tx.timeout, "start", unit)
		case reconcilerule.StepStop:
			err = tx.systemctl.Checked(ctx, tx.timeout, "stop", unit)
		case reconcilerule.StepUnverified:
			err = fmt.Errorf("unable to verify rollback active state for %s", unit)
		case reconcilerule.StepUnsafe:
			err = fmt.Errorf("cannot safely start %s without restored links", unit)
		}
		recordRollbackFailure(&failures, err)
	}
	var priorFailures []string
	for _, gate := range tx.attemptedReadiness.Sorted() {
		if tx.initial[gate] == "failed" {
			priorFailures = append(priorFailures, gate)
			continue
		}
		if len(failures) != 0 || reconcilerule.Running(tx.initial[gate]) {
			continue
		}
		switch state := unitState(ctx, tx.systemctl, gate); state {
		case "":
			recordRollbackFailure(&failures, fmt.Errorf("unable to verify readiness rollback state for %s", gate))
		case "failed":
			recordRollbackFailure(&failures, tx.systemctl.Checked(ctx, unitplan.DefaultTimeout, "reset-failed", gate))
		}
	}
	if tx.stateCommitAttempted {
		if err := restoreReconcileState(args.State, tx.stateBytes); err != nil {
			recordRollbackFailure(&failures, fmt.Errorf("unable to restore reconcile state: %w", err))
		}
	}

	detail := original.Error()
	if len(priorFailures) != 0 {
		detail += "; readiness units already failed before apply: " + strings.Join(priorFailures, ", ")
	}
	if len(failures) != 0 {
		messages := make([]string, 0, len(failures))
		for _, err := range failures {
			messages = append(messages, err.Error())
		}
		detail += "; rollback failed: " + strings.Join(messages, "; ")
	}
	if len(tx.disrupted) != 0 {
		detail += "; transient instances may have been terminated under " + strings.Join(tx.disrupted.Sorted(), ", ") +
			" and cannot be recreated by target restart"
	}
	if len(failures) != 0 || len(tx.disrupted) != 0 {
		detail = "systemd reconcile failed: " + detail + "; manual recovery required"
	}
	return errors.New(detail)
}
