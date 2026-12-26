package control

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/generation"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/updaterule"
)

// appliedApplication is what an update needs to know of an application.
type appliedApplication struct {
	Enabled, Managed *bool
	Workload         struct{ Kind, Activation string }
	Runtime          appbackup.Images
	Storage          []struct{ Resource, Access string }
	Readiness        json.RawMessage
	Updates          struct{ Automatic bool }
}

type appliedState struct {
	StorageResources map[string]struct {
		appbackup.Place
		Scope, StateClass, OnUpdate string
	}
	Services map[string]appliedApplication
}

func (state appliedState) place(id string) appbackup.Place { return state.StorageResources[id].Place }

func (control Control) appliedState() (state appliedState, err error) {
	path := filepath.Join(filepath.Dir(control.Effective), generation.AppliedLink, filepath.Base(control.Effective))
	_, err = statefile.Decode(path, true, &state)
	return state, err
}

// containers returns the image of each container, and whether one of them keeps
// data in a volume of Podman.
func (control Control) containers(id string, application appliedApplication) (images map[string]string, volumes bool, err error) {
	switch application.Runtime.Type {
	case "oci":
		return map[string]string{"": application.Runtime.Image}, false, nil
	case "compose":
		model, err := appsource.ReadCompose(control.appRoot, id, application.Runtime.Source, application.Runtime.Images)
		if err != nil {
			return nil, false, err
		}
		images = map[string]string{}
		for name, container := range model.Services {
			images[name] = container.Image
			for _, volume := range container.Volumes {
				volumes = volumes || volume.Name != "" && volume.Options != "ro"
			}
		}
		return images, volumes, nil
	}
	return nil, false, nil
}

// copied lists the resources of which the new version gets a copy.
func (state appliedState) copied(id string) map[string]appbackup.Place {
	places := map[string]appbackup.Place{}
	for _, attachment := range state.Services[id].Storage {
		resource := state.StorageResources[attachment.Resource]
		if updaterule.Copy(resource.StateClass, attachment.Access == "write", resource.OnUpdate == "share") {
			places[attachment.Resource] = resource.Place
		}
	}
	return places
}

// facts describes the application for the decision about an update.
func (state appliedState) facts(id string, places map[string]appbackup.Place) updaterule.Facts {
	application := state.Services[id]
	facts := updaterule.Facts{
		Containers: appmodel.Enabled(application.Managed) && slices.Contains([]string{"oci", "compose"}, application.Runtime.Type),
		Probed: appmodel.Enabled(application.Enabled) && application.Workload.Kind == "daemon" && application.Workload.Activation == "persistent" &&
			len(application.Readiness) != 0 && string(application.Readiness) != "null",
	}
	for resource := range places {
		facts.Scoped = facts.Scoped || cmp.Or(state.StorageResources[resource].Scope, "system") != "system"
		for other, service := range state.Services {
			for _, attachment := range service.Storage {
				facts.Shared = facts.Shared || other != id && attachment.Resource == resource && attachment.Access == "write"
			}
		}
	}
	return facts
}

func explainRefusal(id string, verdict updaterule.Verdict) error {
	reason := "it has no container images that the NAS manages; update its source by hand"
	switch verdict {
	case updaterule.Admit:
		return nil
	case updaterule.RefuseKind: // the reason above
	case updaterule.RefusePending:
		reason = "the saved settings are not applied yet; run nas-managed-services-control reconcile first"
	case updaterule.RefuseUnproven:
		reason = "nothing would show whether the new version works; the application must always run and have a readiness check"
	case updaterule.RefuseVolumes:
		reason = "a container keeps data in a named volume, which cannot be copied; attach V2 storage instead"
	case updaterule.RefuseScope:
		reason = "it writes to storage with one directory per user or instance; set onUpdate: share when no version converts these files"
	case updaterule.RefuseShared:
		reason = "another application writes to the same storage; set onUpdate: share when no version converts these files"
	}
	return fmt.Errorf("application %q cannot be updated: %s", id, reason)
}

// availability is the last answer of the registries.
type availability struct {
	CheckedAt    string                      `json:"checkedAt"`
	Applications map[string]applicationOffer `json:"applications"`
}

type applicationOffer struct {
	Images []imageUpdate `json:"images"`
	Error  string        `json:"error,omitempty"`
	// Failed is set when the automatic update to these images did not work. It is
	// not tried again.
	Failed bool `json:"failed,omitempty"`
	// Refused says why the update command would not install it.
	Refused string `json:"refused,omitempty"`
}

func newer(updates []imageUpdate) bool {
	return slices.ContainsFunc(updates, func(image imageUpdate) bool { return image.Next != "" })
}

// availablePath cannot be the record of an application, whose name has no dot.
func (control Control) availablePath() string {
	return filepath.Join(control.restore.Updates, "check.available.json")
}

func (control Control) saveAvailable(found availability) error {
	raw, err := json.MarshalIndent(found, "", "  ")
	if err != nil {
		return err
	}
	return statefile.WritePrivate(control.availablePath(), append(raw, '\n'))
}

// offer asks the registries about the image of each container.
func (control Control) offer(ctx context.Context, images map[string]string, breaking bool) ([]imageUpdate, error) {
	updates := []imageUpdate{}
	for _, container := range slices.Sorted(maps.Keys(images)) {
		found, err := control.lookUp(ctx, container, images[container], breaking)
		if err != nil {
			return updates, err
		}
		updates = append(updates, found)
	}
	return updates, nil
}

// checkUpdates asks the registries about every application and keeps the
// answer for the status. It installs what the desired state allows.
func (control Control) checkUpdates(ctx context.Context, install bool) (map[string]any, error) {
	state, err := control.appliedState()
	if err != nil {
		return nil, err
	}
	var last availability
	if _, err := statefile.Decode(control.availablePath(), false, &last); err != nil {
		return nil, err
	}
	found := availability{CheckedAt: time.Now().UTC().Format(time.RFC3339), Applications: map[string]applicationOffer{}}
	var failures []error
	updated := []string{}
	for _, id := range slices.Sorted(maps.Keys(state.Services)) {
		application := state.Services[id]
		facts := state.facts(id, state.copied(id))
		if !facts.Containers || !appmodel.Enabled(application.Enabled) {
			continue
		}
		var offer applicationOffer
		images, volumes, err := control.containers(id, application)
		if err == nil {
			offer.Images, err = control.offer(ctx, images, false)
		}
		if err != nil {
			offer.Error = err.Error()
		}
		facts.Volumes, facts.Applied = volumes, true
		if err := explainRefusal(id, updaterule.Decide(facts)); err != nil {
			offer.Refused = err.Error()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		earlier := last.Applications[id]
		offer.Failed = earlier.Failed && slices.Equal(earlier.Images, offer.Images)
		if install && application.Updates.Automatic && newer(offer.Images) && !offer.Failed {
			if err := control.automatic(ctx, id); err != nil {
				failures = append(failures, err)
				// Another operation that holds the lock says nothing about the images.
				offer.Failed = errors.As(err, new(editor.UncertainError))
			} else {
				updated = append(updated, id)
				continue
			}
		}
		found.Applications[id] = offer
	}
	failures = append(failures, control.saveAvailable(found))
	return map[string]any{"ok": true, "available": found, "updated": updated}, errors.Join(failures...)
}

func (control Control) automatic(ctx context.Context, id string) error {
	operation, err := acquire(update, "update-application "+id, true)
	if err != nil {
		return err
	}
	defer operation.Release()
	_, err = control.updateApplication(ctx, id, false)
	operation.Ended(err)
	return err
}

// observeUpdates adds the last answer of the registries to the status.
func (control Control) observeUpdates(rows []editor.Object) (checkedAt any) {
	var found availability
	// The status also works without this answer.
	if raw, err := statefile.Decode(control.availablePath(), false, &found); err != nil || raw == nil {
		return nil
	}
	for _, row := range rows {
		if offer, known := found.Applications[editor.String(row["id"], "")]; known && row["effective"] == true {
			row["update"] = offer
		}
	}
	return found.CheckedAt
}

// forgetOffer removes an application from the last answer after its update.
func (control Control) forgetOffer(id string) error {
	var found availability
	if raw, err := statefile.Decode(control.availablePath(), false, &found); err != nil || raw == nil {
		return err
	}
	delete(found.Applications, id)
	return control.saveAvailable(found)
}

// updateRow returns the status of an application that is applied and works.
func (control Control) updateRow(ctx context.Context, id string) (row editor.Object, applied bool, err error) {
	status, err := control.Status(ctx)
	if err != nil {
		return nil, false, err
	}
	rows, _ := status["services"].([]editor.Object)
	for _, row := range rows {
		if row["id"] == id {
			milestones, _ := row["milestones"].(editor.Object)
			return row, milestones["applied"] == milestoneYes, nil
		}
	}
	return nil, false, fmt.Errorf("unknown Managed Services V2 service %q", id)
}

func (control Control) updateApplication(ctx context.Context, id string, breaking bool) (map[string]any, error) {
	row, applied, err := control.updateRow(ctx, id)
	if err != nil {
		return nil, err
	}
	state, err := control.appliedState()
	if err != nil {
		return nil, err
	}
	places := state.copied(id)
	facts := state.facts(id, places)
	facts.Applied = applied
	images, volumes, err := control.containers(id, state.Services[id])
	if err != nil {
		return nil, err
	}
	facts.Volumes = volumes
	if err := explainRefusal(id, updaterule.Decide(facts)); err != nil {
		return nil, err
	}
	resources, err := control.desiredStorage()
	if err != nil {
		return nil, err
	}
	for resource := range places {
		if err := checkPlace(resources, resource); err != nil {
			return nil, fmt.Errorf("application %q cannot be updated: %w", id, err)
		}
	}
	updates, err := control.offer(ctx, images, breaking)
	if err != nil {
		return nil, err
	}
	if !newer(updates) {
		return map[string]any{"ok": true, "updated": false, "images": updates}, control.forgetOffer(id)
	}
	kept, err := control.settleUpdate(ctx, id, state, resources)
	if err != nil {
		return nil, err
	}
	before, after, unpinned := map[string]string{}, map[string]string{}, false
	for _, image := range updates {
		before[image.Container] = image.Current
		after[image.Container] = cmp.Or(image.Next, image.Current)
		unpinned = unpinned || images[image.Container] != image.Current
		if err := control.restore.Pull(ctx, after[image.Container]); err != nil {
			return nil, fmt.Errorf("the new image cannot be fetched, so nothing was changed: %w", err)
		}
	}
	if unpinned {
		// The previous version must stay the build that runs now, whatever its
		// tag means later.
		result, err := editor.Rewrite(control.Options, id, before, nil)
		if err == nil {
			_, err = control.complete(ctx, result, false)
		}
		if err != nil {
			return nil, fmt.Errorf("the present images could not be named with their digests: %w", err)
		}
		if row, _, err = control.updateRow(ctx, id); err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC()
	moves, err := control.restore.PlanMoves(ctx, places, now)
	if err != nil {
		return nil, err
	}
	record := appbackup.UpdateRecord{Application: id, StartedAt: now.Format(time.RFC3339), Before: before, After: after, Moves: moves}
	result, err := control.install(ctx, record, rowUnits(row))
	if err != nil {
		return nil, err
	}
	result["updated"], result["update"], result["kept"] = true, record, kept
	return result, control.forgetOffer(id)
}

func (control Control) settleUpdate(ctx context.Context, id string, state appliedState, resources map[string]any) ([]string, error) {
	return control.restore.SettleUpdate(ctx, id, func(id string) string { return storagePlace(resources, id).Path },
		func(id string) string { return state.place(id).Path })
}

func rowUnits(row editor.Object) []string {
	entries, _ := row["units"].([]editor.Object)
	units := []string{}
	for _, entry := range entries {
		units = append(units, editor.String(entry["unit"], ""))
	}
	return units
}

// hold keeps the users of an application away until release.
func (control Control) hold(id string) (release func(), err error) {
	path := filepath.Join(control.held, id)
	// Caddy reads the directory as its own user.
	err = os.MkdirAll(control.held, 0o755) // #nosec G301 -- it holds only names
	if err == nil {
		err = os.WriteFile(path, nil, 0o644) // #nosec G306 -- an empty marker
	}
	return func() { _ = os.Remove(path) }, err
}

// starts tells the runs of units apart.
func (control Control) starts(ctx context.Context, units []string) (string, error) {
	out, err := control.systemd(ctx, 30*time.Second, append([]string{"show", "--property=Id,ActiveState,ActiveEnterTimestampMonotonic", "--"}, units...)...)
	return string(out), err
}

// install stops the application, copies its data and starts the new version on
// the copy. The desired state changes in one step, so the previous version
// always finds the data that it left.
func (control Control) install(ctx context.Context, record appbackup.UpdateRecord, units []string) (result map[string]any, err error) {
	id := record.Application
	if err := control.restore.PersistUpdate(record); err != nil {
		return nil, err
	}
	release, err := control.hold(id)
	defer release()
	if err != nil {
		return nil, err
	}
	// The previous version returns although the caller gave up.
	recovery := context.WithoutCancel(ctx)
	timeout := control.reconcileTimeout()
	restart := func(cause error) error {
		if _, err := control.systemd(recovery, timeout, append([]string{"start", "--"}, units...)...); err != nil {
			return fmt.Errorf("%w. The previous version did not start again: %w", cause, err)
		}
		// This starts the applications that need this one.
		if err := control.reconcile(recovery); err != nil {
			return fmt.Errorf("%w. The applications that use it may not run: %w", cause, err)
		}
		return cause
	}
	if _, err := control.systemd(ctx, timeout, append([]string{"stop", "--"}, units...)...); err != nil {
		return nil, restart(fmt.Errorf("application %q did not stop, so nothing was changed: %w", id, err))
	}
	stopped, err := control.starts(ctx, units)
	if err == nil && (strings.Contains(stopped, "ActiveState=active") || strings.Contains(stopped, "ActiveState=activating")) {
		err = errors.New("something started it again")
	}
	if err == nil {
		err = control.restore.CopyMoves(ctx, record.Moves)
	}
	if err != nil {
		return nil, restart(fmt.Errorf("the data of application %q could not be copied, so nothing was changed: %w", id, err))
	}
	moves := map[string]editor.Move{}
	for _, move := range record.Moves {
		moves[move.Resource] = editor.Move{Previous: move.Previous, Next: move.Copy}
	}
	// An apply for another reason may have started the application meanwhile.
	// What it wrote then is not in the copy.
	if again, startErr := control.starts(ctx, units); startErr != nil || again != stopped {
		err = errors.Join(startErr, errors.New("the application was started during the copy; try again"))
	} else {
		result, err = editor.Rewrite(control.Options, id, record.After, moves)
	}
	if err == nil {
		if result, err = control.complete(ctx, result, false); err != nil {
			err = control.awaitReturn(recovery, err)
		}
	}
	if err != nil {
		err = restart(fmt.Errorf("the update of application %q failed, and the previous version returns with its data: %w", id, err))
		return nil, errors.Join(err, control.dropFailed(recovery, id))
	}
	record.Proven = true
	return result, control.restore.PersistUpdate(record)
}

// awaitReturn waits until a failed apply brought the last desired state back.
// Starting the unit that does this waits for its run, and does nothing after that.
func (control Control) awaitReturn(ctx context.Context, cause error) error {
	if _, err := control.systemd(ctx, control.reconcileTimeout(), "start", "--", "nas-v2-apply-failed.service"); err != nil {
		return fmt.Errorf("%w; the last state did not return: %w", cause, err)
	}
	return cause
}

// dropFailed removes the copies of a failed update when neither state names
// them. Otherwise the next update does.
func (control Control) dropFailed(ctx context.Context, id string) error {
	state, err := control.appliedState()
	if err != nil {
		return err
	}
	resources, err := control.desiredStorage()
	if err != nil {
		return err
	}
	record, err := control.restore.LastUpdate(id)
	if err != nil || record == nil {
		return err
	}
	for _, move := range record.Moves {
		if place := move.Previous; storagePlace(resources, move.Resource) != place || state.place(move.Resource) != place {
			return nil
		}
	}
	_, err = control.settleUpdate(ctx, id, state, resources)
	return err
}
