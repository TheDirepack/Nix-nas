package history

import (
	"context"
	"errors"
	"github.com/TheDirepack/Nix-nas/go/internal/applyrule"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func (history History) acknowledge(ctx context.Context, commit, pending string) (map[string]any, error) {
	current, err := history.matches(ctx, commit)
	if err != nil {
		return nil, err
	}
	// The marker has content when an application source changed. That is not
	// part of the revision, so another apply has to look at it.
	marker, err := statefile.Read(pending, false)
	if err != nil {
		return nil, err
	}
	if current && len(marker) == 0 {
		if err := statefile.Remove(pending); err != nil {
			return nil, err
		}
	}
	return map[string]any{"ok": true, "current": current, "pending": pending, "commit": commit}, nil
}

type historyRefs struct {
	desired, applied, previous string
}

func (history History) readRefs(ctx context.Context) (historyRefs, error) {
	head, headErr := history.revision(ctx, desiredRef)
	applied, appliedErr := history.revision(ctx, appliedRef)
	previous, previousErr := history.revision(ctx, previousAppliedRef)
	return historyRefs{desired: head, applied: applied, previous: previous}, errors.Join(headErr, appliedErr, previousErr)
}

// restore returns the authority to the last applied revision. The result says
// in retry whether another apply can do better than the failed one. attempted
// is the digest of the files that the failed apply read. An edit that did not
// compile has no revision, so its files are kept next to the restored ones.
func (history History) restore(ctx context.Context, failed, attempted, message string) (map[string]any, error) {
	applied, err := history.revision(ctx, appliedRef)
	if err != nil {
		return nil, err
	}
	previous, err := history.revision(ctx, previousAppliedRef)
	if err != nil {
		return nil, err
	}
	current, err := desiredstate.Read(history.Authority)
	if err != nil {
		return nil, err
	}
	head, err := history.revision(ctx, desiredRef)
	if err != nil {
		return nil, err
	}
	unchanged := true
	if failed != "" {
		failedSnapshot, err := history.snapshot(ctx, failed)
		if err != nil {
			return nil, err
		}
		unchanged = failedSnapshot.Equal(current.Files)
	}
	target, restoration := applyrule.RestoreDesired(applied, previous, failed, unchanged, current.Revision() == attempted)
	switch restoration {
	case applyrule.RestoreRevision: // the target becomes the desired revision
	case applyrule.RestoreNothing:
		return nil, errors.New("no last-applied desired-state revision exists")
	case applyrule.RestoreSuperseded:
		// The generated files go back to the revision before the failed one, so
		// the revision that counts as applied goes with them.
		if target != applied {
			if err := history.update(ctx, updateHistoryRef(appliedRef, target, applied), updateHistoryRef(previousAppliedRef, "", previous)); err != nil {
				return nil, err
			}
		}
		return map[string]any{"ok": true, "changed": false, "superseded": true, "retry": true, "failedCommit": failed,
			"restoredFrom": nil, "applied": target, "head": NullRevision(head)}, nil
	case applyrule.RestoreUseless:
		// The files are the ones that worked before, so the cause lies elsewhere.
		return map[string]any{"ok": true, "changed": false, "superseded": false, "retry": false, "failedCommit": failed,
			"restoredFrom": applied, "head": NullRevision(head)}, nil
	}
	snapshot, err := history.snapshot(ctx, target)
	if err != nil {
		return nil, err
	}
	committed, err := history.snapshot(ctx, head)
	if err != nil {
		return nil, err
	}
	next := head
	if !committed.Equal(snapshot) {
		tree, err := history.tree(ctx, snapshot)
		if err != nil {
			return nil, err
		}
		next, err = history.commit(ctx, tree, head, message)
		if err != nil {
			return nil, err
		}
	}
	changed := !current.Files.Equal(snapshot)
	rejected := []string{}
	if changed {
		if rejected, err = current.SetAside(snapshot); err != nil {
			return nil, err
		}
	}
	restored := current
	if changed {
		if restored, err = current.Replace(snapshot); err != nil {
			return nil, err
		}
	}
	var edits []string
	if next != head {
		edits = append(edits, updateHistoryRef(desiredRef, next, head))
	}
	if target != applied {
		edits = append(edits, updateHistoryRef(appliedRef, target, applied))
	}
	if previous != "" {
		edits = append(edits, updateHistoryRef(previousAppliedRef, "", previous))
	}
	if len(edits) != 0 {
		if err := history.update(ctx, edits...); err != nil {
			// Git can commit the transaction before the coordinator sees its exit.
			check, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			refs, inspectErr := history.readRefs(check)
			switch {
			case inspectErr != nil:
				return nil, errors.Join(err, inspectErr)
			case refs == (historyRefs{desired: next, applied: target}):
			case refs == (historyRefs{desired: head, applied: applied, previous: previous}):
				if changed {
					_, undoErr := restored.Replace(current.Files)
					err = errors.Join(err, undoErr)
				}
				return nil, err
			default:
				return nil, errors.Join(err, errors.New("history refs changed during rollback"))
			}
		}
	}
	return map[string]any{"ok": true, "changed": changed || next != head, "superseded": false,
		"retry": changed || next != head || target != applied, "failedCommit": NullRevision(failed), "rejected": rejected,
		"restoredFrom": target, "head": next}, nil
}
