// Package history keeps the versions of the desired state in a Git repository.
package history

import (
	"context"
	"errors"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
)

const (
	appliedRef         = "refs/nas/applied"
	previousAppliedRef = "refs/nas/previous-applied"
	desiredRef         = "refs/heads/main"
	RecordMessage      = "Update Managed Services V2 desired state"
	restoreMessage     = "Automatic rollback to last applied Managed Services V2 state"
)

func (history History) bootstrapFiles() desiredstate.Files {
	return desiredstate.Files{desiredstate.SingleName(history.Authority): []byte("schemaVersion: 3\nservices: {}\n")}
}

type History struct {
	Authority, Repository, Git string
}

func (history History) Bootstrap(ctx context.Context) (map[string]any, error) {
	applied, err := history.revision(ctx, appliedRef)
	if err != nil {
		return nil, err
	}
	if applied != "" {
		return map[string]any{"ok": true, "created": false, "applied": applied}, nil
	}
	head, err := history.revision(ctx, desiredRef)
	if err != nil {
		return nil, err
	}
	if head != "" {
		return nil, errors.New("history has desired revisions but no applied revision; refusing to invent a first-boot rollback target")
	}
	tree, err := history.tree(ctx, history.bootstrapFiles())
	if err != nil {
		return nil, err
	}
	revision, err := history.commit(ctx, tree, "", "Managed Services V2 bootstrap baseline")
	if err != nil {
		return nil, err
	}
	if err := history.update(ctx, updateHistoryRef(desiredRef, revision, ""), updateHistoryRef(appliedRef, revision, "")); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "created": true, "applied": revision}, nil
}

func (history History) record(ctx context.Context, message string) (map[string]any, error) {
	current, err := desiredstate.Read(history.Authority)
	if err != nil {
		return nil, err
	}
	return history.RecordSnapshot(ctx, current.Files, message)
}

func (history History) RecordSnapshot(ctx context.Context, files desiredstate.Files, message string) (map[string]any, error) {
	head, err := history.revision(ctx, desiredRef)
	if err != nil {
		return nil, err
	}
	if head != "" {
		previous, err := history.snapshot(ctx, head)
		if err != nil {
			return nil, err
		}
		if previous.Equal(files) {
			return map[string]any{"ok": true, "changed": false, "head": head, "authority": history.Authority}, nil
		}
	}
	tree, err := history.tree(ctx, files)
	if err != nil {
		return nil, err
	}
	next, err := history.commit(ctx, tree, head, message)
	if err != nil {
		return nil, err
	}
	if err := history.update(ctx, updateHistoryRef(desiredRef, next, head)); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "changed": true, "head": next, "authority": history.Authority}, nil
}

func (history History) mark(ctx context.Context, requested string) (map[string]any, error) {
	desired := requested
	if desired == "" {
		desired = "HEAD"
	}
	verified, err := history.revision(ctx, desired)
	if err != nil {
		return nil, err
	}
	if verified == "" {
		return nil, errors.New("cannot mark an unknown desired-state revision as applied")
	}
	applied, err := history.revision(ctx, appliedRef)
	if err != nil {
		return nil, err
	}
	previous, err := history.revision(ctx, previousAppliedRef)
	if err != nil {
		return nil, err
	}
	// A repeated mark for the same revision must retain the earlier rollback target.
	if applied == verified && previous != "" {
		return map[string]any{"ok": true, "applied": applied, "previousApplied": NullRevision(previous)}, nil
	}
	edits := []string{updateHistoryRef(appliedRef, verified, applied)}
	if applied != "" || previous != "" {
		edits = append(edits, updateHistoryRef(previousAppliedRef, applied, previous))
	}
	if err := history.update(ctx, edits...); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "applied": verified, "previousApplied": NullRevision(applied)}, nil
}

func (history History) clear(ctx context.Context) (map[string]any, error) {
	previous, err := history.revision(ctx, previousAppliedRef)
	if err == nil && previous != "" {
		err = history.update(ctx, updateHistoryRef(previousAppliedRef, "", previous))
	}
	return map[string]any{"ok": true, "cleared": NullRevision(previous)}, err
}

// matches reports whether the authority has exactly the bytes of a commit.
func (history History) matches(ctx context.Context, commit string) (bool, error) {
	committed, err := history.snapshot(ctx, commit)
	if err != nil {
		return false, err
	}
	live, err := desiredstate.Read(history.Authority)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && committed.Equal(live.Files), err
}

func (history History) status(ctx context.Context) (map[string]any, error) {
	if _, err := os.Lstat(history.Repository); errors.Is(err, os.ErrNotExist) {
		return map[string]any{"ok": true, "initialized": false, "desired": nil, "applied": nil}, nil
	}
	desired, err := history.revision(ctx, "HEAD")
	if err != nil {
		return nil, err
	}
	applied, err := history.revision(ctx, appliedRef)
	return map[string]any{"ok": true, "initialized": true, "desired": NullRevision(desired),
		"applied": NullRevision(applied), "inSync": desired != "" && desired == applied}, err
}

// Request is one action on the history. LockFD names an inherited lock of
// the authority, or -1.
type Request struct {
	Action, Commit, Failed, Attempted, Message, Pending string
	LockFD                                              int
}

func (history History) Perform(ctx context.Context, request Request) (map[string]any, error) {
	switch request.Action {
	case "status":
		return history.status(ctx)
	case "matches":
		// The caller holds the authority lock across its own use of the answer.
		current, err := history.matches(ctx, request.Commit)
		if err == nil && !current {
			err = errors.New("the desired authority differs from the revision")
		}
		return map[string]any{"ok": true, "commit": request.Commit}, err
	case "bootstrap", "init", "record", "mark-applied", "restore-applied", "clear-previous-applied", "ack-pending":
	default:
		return nil, errors.New("invalid history action")
	}
	lock, err := desiredstate.Lock(history.Authority, request.LockFD)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := history.EnsureRepository(ctx); err != nil {
		return nil, err
	}
	switch request.Action {
	case "init":
		return map[string]any{"ok": true}, nil
	case "bootstrap":
		return history.Bootstrap(ctx)
	case "record":
		if request.Message == "" {
			request.Message = RecordMessage
		}
		return history.record(ctx, request.Message)
	case "mark-applied":
		return history.mark(ctx, request.Commit)
	case "restore-applied":
		if request.Message == "" {
			request.Message = restoreMessage
		}
		return history.restore(ctx, request.Failed, request.Attempted, request.Message)
	case "clear-previous-applied":
		return history.clear(ctx)
	case "ack-pending":
		return history.acknowledge(ctx, request.Commit, request.Pending)
	default:
		return nil, errors.New("invalid history action")
	}
}
