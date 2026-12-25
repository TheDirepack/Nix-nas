package cockpitapi

import (
	"encoding/json"
	"errors"

	"github.com/TheDirepack/Nix-nas/go/internal/disks"
)

// DisksOverview lists the pools and the disks that no pool uses.
func (a *App) DisksOverview() (disks.Overview, error) { return disks.New().Overview() }

// DisksRequest is a change of disks from the page.
type DisksRequest struct{ request disks.Request }

// NewDisksRequest reads a change of disks.
func NewDisksRequest(text string) (DisksRequest, error) {
	var change DisksRequest
	if !decodeStrict([]byte(text), &change.request) {
		return DisksRequest{}, apiErrorf("Invalid change of disks")
	}
	return change, nil
}

// DisksReview describes a change without making it.
func (a *App) DisksReview(change DisksRequest) (disks.Plan, error) {
	return disks.New().Review(change.request)
}

// DisksChange makes a reviewed change.
func (a *App) DisksChange(change DisksRequest) (json.RawMessage, error) {
	if err := disks.New().Change(change.request); err != nil {
		if errors.Is(err, disks.ErrStarted) {
			return nil, &UncertainError{err.Error()}
		}
		return nil, err
	}
	return json.RawMessage(`{"ok":true}`), nil
}

// DisksStopTest ends the test of a disk.
func (a *App) DisksStopTest(path string) (json.RawMessage, error) {
	if err := disks.New().StopTest(path); err != nil {
		return nil, err
	}
	return json.RawMessage(`{"ok":true}`), nil
}
