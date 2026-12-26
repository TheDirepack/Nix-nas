package control

import (
	"context"
	"errors"
	"fmt"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
)

// OptionArguments checks the arguments of the commands that need more than their
// count.
func OptionArguments(args []string) bool {
	switch args[0] {
	case "check-updates":
		return len(args) == 1 || args[1] == "--automatic"
	case "update-application":
		return len(args) == 2 || args[2] == "--major"
	case "review-data":
		return len(args) != 2
	case "restore-data":
		return len(args) == 3 || args[3] == "--accept-mismatch"
	}
	return true
}

func (control Control) desiredStorage() (map[string]any, error) {
	snapshot, err := desiredstate.Read(control.Options.Spec)
	if err != nil {
		return nil, err
	}
	document, err := snapshot.Document()
	if err != nil {
		return nil, err
	}
	resources, _ := document["storageResources"].(map[string]any)
	return resources, nil
}

func storagePlace(resources map[string]any, id string) appbackup.Place {
	resource, _ := resources[id].(map[string]any)
	return editor.StoragePlace(resource)
}

func (control Control) reviewData(ctx context.Context, args []string) (map[string]any, error) {
	if len(args) != 0 {
		comparison, err := control.restore.Compare(ctx, args[0], args[1])
		return map[string]any{"ok": true, "comparison": comparison}, err
	}
	resources, err := control.desiredStorage()
	if err != nil {
		return nil, err
	}
	last, err := control.restore.Last(func(id string) string { return storagePlace(resources, id).Path })
	return map[string]any{"ok": true, "last": last}, err
}

// checkPlace refuses a resource whose directory another resource also uses. The
// restored data would be at a place that the other one does not name.
func checkPlace(resources map[string]any, id string) error {
	path := storagePlace(resources, id).Path
	for other := range resources {
		place := storagePlace(resources, other).Path
		if other != id && (rootedfs.Beneath(path, place) || rootedfs.Beneath(place, path)) {
			return fmt.Errorf("storage resources %q and %q share a directory; restore their files by hand", id, other)
		}
	}
	return nil
}

func (control Control) restoreData(ctx context.Context, id, directory string, accepted bool) (map[string]any, error) {
	resources, err := control.desiredStorage()
	if err != nil {
		return nil, err
	}
	earlier, err := control.restore.Settle(ctx, func(id string) string { return storagePlace(resources, id).Path })
	if err != nil {
		return nil, err
	}
	result, err := control.replaceData(ctx, resources, id, directory, accepted)
	if earlier != nil {
		if err != nil {
			return nil, fmt.Errorf("%w. %s", err, earlier.Message)
		}
		result["earlier"] = earlier
	}
	return result, err
}

func (control Control) replaceData(ctx context.Context, resources map[string]any, id, directory string, accepted bool) (map[string]any, error) {
	comparison, err := control.restore.Compare(ctx, id, directory)
	if err != nil {
		return nil, err
	}
	if storagePlace(resources, id) != comparison.Current {
		return nil, fmt.Errorf("the desired state names another place for resource %q than the applied one; run nas-managed-services-control reconcile first", id)
	}
	if err := errors.Join(checkPlace(resources, id), comparison.Admit(accepted)); err != nil {
		return nil, err
	}
	place, err := control.restore.Prepare(ctx, comparison)
	if err != nil {
		return nil, err
	}
	result, err := editor.Rewrite(control.Options, "", nil, map[string]editor.Move{id: {Previous: comparison.Current, Next: place}})
	if err != nil {
		if !errors.As(err, new(editor.UncertainError)) {
			err = errors.Join(err, control.restore.Discard(ctx, place))
		}
		return nil, err
	}
	result["comparison"], result["restored"], result["previous"] = comparison, place, comparison.Current
	result, err = control.complete(ctx, result, false)
	if err != nil {
		return nil, fmt.Errorf("%w. The previous data stays in %s; nas-managed-services-control review-data says which data is in use", err, comparison.Current.Path)
	}
	return result, nil
}
