package identity

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/hostfs"
	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

var (
	syncthingVerifyAttempts = 5
	syncthingVerifyInterval = 500 * time.Millisecond
)

func foldersByID(items []ObservedFolder) (map[string]ObservedFolder, error) {
	out := make(map[string]ObservedFolder, len(items))
	for _, item := range items {
		if item.ID == "" {
			return nil, syncErr("Syncthing folder configuration contains an invalid object")
		}
		if _, dup := out[item.ID]; dup {
			return nil, syncErr("Syncthing folder configuration contains duplicate identifier %s", item.ID)
		}
		out[item.ID] = item
	}
	return out, nil
}

func devicesByID(items []ObservedDevice) (map[DeviceID]ObservedDevice, error) {
	out := make(map[DeviceID]ObservedDevice, len(items))
	for _, item := range items {
		if item.DeviceID.s == "" {
			return nil, syncErr("Syncthing device configuration contains an invalid object")
		}
		if _, dup := out[item.DeviceID]; dup {
			return nil, syncErr("Syncthing device configuration contains duplicate identifier %s", item.DeviceID)
		}
		out[item.DeviceID] = item
	}
	return out, nil
}

// folderConverged reports whether observed carries every desired setting.
// It may be shared with the local device besides the desired ones, and Syncthing
// may add versioning parameters of its own.
func folderConverged(observed ObservedFolder, want SyncthingFolder, local DeviceID) bool {
	if observed.Label != want.Label || observed.Path != want.Path || observed.Type != want.Type ||
		observed.IgnorePerms != want.IgnorePerms || observed.FSWatcherEnabled != want.FSWatcherEnabled ||
		observed.RescanIntervalS != want.RescanIntervalS || observed.PullerMaxPendingKiB != want.PullerMaxPendingKiB ||
		observed.ScanProgressIntervalS != want.ScanProgressIntervalS || observed.Versioning.Type != want.Versioning.Type {
		return false
	}
	for key, value := range want.Versioning.Params {
		if got, ok := observed.Versioning.Params[key]; !ok || got != value {
			return false
		}
	}
	return identityrule.SharedExactly(sharedDevices(observed.Devices), sharedDevices(want.Devices), local.s)
}

func sharedDevices(devices []FolderDevice) []string {
	out := make([]string, len(devices))
	for i, device := range devices {
		out[i] = device.DeviceID.s
	}
	return out
}

func deviceConverged(observed ObservedDevice, want SyncthingDevice) bool {
	return observed.Name == want.Name && observed.AutoAcceptFolders == want.AutoAcceptFolders &&
		observed.NumConnections == want.NumConnections && slices.Equal(observed.Addresses, want.Addresses)
}

type observedSets struct {
	folders map[string]ObservedFolder
	devices map[DeviceID]ObservedDevice
}

func readObserved(api SyncthingAPI) (observedSets, error) {
	folders, err := api.Folders()
	if err != nil {
		return observedSets{}, err
	}
	devices, err := api.Devices()
	if err != nil {
		return observedSets{}, err
	}
	var sets observedSets
	if sets.folders, err = foldersByID(folders); err != nil {
		return observedSets{}, err
	}
	if sets.devices, err = devicesByID(devices); err != nil {
		return observedSets{}, err
	}
	return sets, nil
}

// VerifySyncthingConfiguration polls the live configuration until it
// converges on the desired objects and no removed object remains.
func VerifySyncthingConfiguration(api SyncthingAPI, desired DesiredSet, removedFolders map[string]struct{}, removedDevices map[DeviceID]struct{}) error {
	local, err := api.LocalDevice()
	if err != nil {
		return err
	}
	for attempt := 0; attempt < syncthingVerifyAttempts; attempt++ {
		observed, err := readObserved(api)
		if err != nil {
			return err
		}
		problem := ""
		for _, id := range sortedFolderIDs(desired.Folders) {
			if seen, ok := observed.folders[id.s]; !ok || !folderConverged(seen, desired.Folders[id], local) {
				problem = fmt.Sprintf("Syncthing folder %s did not converge to the desired configuration", id)
				break
			}
		}
		if problem == "" {
			for _, id := range sortedDeviceIDs(desired.Devices) {
				if seen, ok := observed.devices[id]; !ok || !deviceConverged(seen, desired.Devices[id]) {
					problem = fmt.Sprintf("Syncthing device %s did not converge to the desired configuration", id)
					break
				}
			}
		}
		var retained []string
		for id := range removedFolders {
			if _, ok := observed.folders[id]; ok {
				retained = append(retained, id)
			}
		}
		sort.Strings(retained)
		if problem == "" && len(retained) > 0 {
			problem = "Syncthing retained removed managed folder(s): " + strings.Join(retained, ", ")
		}
		retained = nil
		for id := range removedDevices {
			if _, ok := observed.devices[id]; ok {
				retained = append(retained, id.s)
			}
		}
		sort.Strings(retained)
		if problem == "" && len(retained) > 0 {
			problem = "Syncthing retained removed managed device(s): " + strings.Join(retained, ", ")
		}
		if problem == "" {
			return nil
		}
		if attempt+1 >= syncthingVerifyAttempts {
			return syncErr("%s", problem)
		}
		sleep(syncthingVerifyInterval)
	}
	return nil
}

func sortedFolderIDs(m map[FolderID]SyncthingFolder) []FolderID {
	out := make([]FolderID, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].s < out[j].s })
	return out
}

func sortedDeviceIDs[V any](m map[DeviceID]V) []DeviceID {
	out := make([]DeviceID, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].s < out[j].s })
	return out
}

// EnsureSyncthingFolder creates the receive folder of one user, and the personal
// share around it for an account that was created in Authentik. No link is
// followed.
func EnsureSyncthingFolder(shareRoot syspath.Abs, id FolderID) error {
	name, ok := identityrule.ManagedFolder(id.s)
	if !ok {
		return syncErr("Not a managed Syncthing folder: %s", id)
	}
	share, err := personalShare(shareRoot, Username{s: name})
	if err != nil {
		return err
	}
	copyparty, err := hostfs.UserID(syspath.MustAccount("copyparty"))
	if err != nil {
		return err
	}
	syncthing, err := hostfs.UserID(syspath.MustAccount("syncthing"))
	if err != nil {
		return err
	}
	group, err := hostfs.GroupID(syspath.MustAccount("copyparty"))
	if err != nil {
		return err
	}
	for _, directory := range []struct {
		path  syspath.Abs
		owner int
	}{{share, copyparty}, {share.Join(syspath.MustName("syncthing")), syncthing}} {
		if err := hostfs.MkdirExisting(directory.path, directory.owner, group, 0o2770); err != nil {
			return syncErrFrom(err, "Unable to create the folder %s: %s", directory.path, err)
		}
	}
	return nil
}

// SyncthingReconciler reconciles Authentik-owned Syncthing objects.
type SyncthingReconciler struct {
	Cfg          Config
	API          SyncthingAPI
	EnsureFolder func(FolderID) error
	WriteJSON    func(path string, value any) error
}

// NewSyncthingReconciler wires the production dependencies.
func NewSyncthingReconciler(cfg Config) *SyncthingReconciler {
	return &SyncthingReconciler{Cfg: cfg, API: NewSyncthingClient(cfg),
		EnsureFolder: func(id FolderID) error { return EnsureSyncthingFolder(cfg.ShareRoot, id) }}
}

func (r *SyncthingReconciler) write(path syspath.Abs, value any) error {
	if r.WriteJSON != nil {
		return r.WriteJSON(path.String(), value)
	}
	return opjournal.AtomicWriteJSON(path.String(), value, 0o600)
}

func folderKeySet(m map[FolderID]SyncthingFolder) map[string]struct{} {
	out := make(map[string]struct{}, len(m))
	for id := range m {
		out[id.s] = struct{}{}
	}
	return out
}

func deviceKeySet(m map[DeviceID]SyncthingDevice) map[DeviceID]struct{} {
	out := make(map[DeviceID]struct{}, len(m))
	for id := range m {
		out[id] = struct{}{}
	}
	return out
}

func (r *SyncthingReconciler) endpointError() error {
	if !r.Cfg.SyncthingURL.IsZero() {
		return nil
	}
	reason := r.Cfg.SyncthingURLError
	if reason == "" {
		reason = "not resolved"
	}
	return syncErr("Syncthing endpoint is unavailable: %s", reason)
}

// ReconcileResult counts the reconciled Syncthing objects and lists the user
// settings that were left out.
type ReconcileResult struct {
	Folders        int           `json:"folders"`
	Devices        int           `json:"devices"`
	RemovedFolders int           `json:"removedFolders"`
	RemovedDevices int           `json:"removedDevices"`
	Skipped        []SkippedSync `json:"skipped"`
}

// syncPlanner derives the desired configuration from the current use of devices.
type syncPlanner func(uses map[DeviceID]deviceUse) (DesiredSet, []SkippedSync, error)

// Reconcile applies the model's Syncthing desired state when Syncthing is enabled.
func (r *SyncthingReconciler) Reconcile(model IdentityModel) (ReconcileResult, error) {
	if !r.Cfg.SyncthingEnabled {
		return ReconcileResult{}, nil
	}
	if err := r.endpointError(); err != nil {
		return ReconcileResult{}, err
	}
	claims, invalid, err := syncthingClaims(model)
	if err != nil {
		return ReconcileResult{}, err
	}
	for _, name := range model.RejectedGroups {
		fmt.Fprintf(r.Cfg.stderr(), "nas-identity-sync: ignoring Authentik group %q: its name could pass for another group\n", name)
	}
	result, err := r.reconcile(func(uses map[DeviceID]deviceUse) (DesiredSet, []SkippedSync, error) {
		desired, conflicts, err := desiredSyncthing(claims, uses, r.Cfg.ShareRoot)
		return desired, append(invalid, conflicts...), err
	})
	for _, skipped := range result.Skipped {
		fmt.Fprintf(r.Cfg.stderr(), "nas-identity-sync: Syncthing settings of %s not applied: %s\n", skipped.User, skipped.Reason)
	}
	return result, err
}

// currentUses reads how the observed devices are used: a device that is not
// owned is foreign, and one shared with a single owned folder has a holder.
func currentUses(observed observedSets, ownedFolders map[string]struct{}, ownedDevices map[DeviceID]struct{}) map[DeviceID]deviceUse {
	uses := map[DeviceID]deviceUse{}
	for id := range observed.devices {
		_, owned := ownedDevices[id]
		uses[id] = deviceUse{foreign: !owned}
	}
	shared := map[DeviceID]bool{}
	for id, folder := range observed.folders {
		user, managed := identityrule.ManagedFolder(id)
		if _, owned := ownedFolders[id]; !owned || !managed {
			continue
		}
		for _, device := range folder.Devices {
			use := uses[device.DeviceID]
			use.holder = user
			if shared[device.DeviceID] {
				use.holder = ""
			}
			shared[device.DeviceID] = true
			uses[device.DeviceID] = use
		}
	}
	return uses
}

// prepareFolders creates the receive folders. A folder that cannot be prepared
// is not added to Syncthing, but one that Syncthing already has is kept.
func (r *SyncthingReconciler) prepareFolders(desired DesiredSet, observed observedSets) error {
	var failures []error
	for _, id := range sortedFolderIDs(desired.Folders) {
		err := r.EnsureFolder(id)
		if err == nil {
			continue
		}
		failures = append(failures, err)
		if _, exists := observed.folders[id.s]; exists {
			continue
		}
		for _, device := range desired.Folders[id].Devices {
			delete(desired.Devices, device.DeviceID)
		}
		delete(desired.Folders, id)
	}
	return errors.Join(failures...)
}

// reconcile applies the planned configuration. Removals come first, so that a
// failure to add something never keeps access that was withdrawn.
func (r *SyncthingReconciler) reconcile(plan syncPlanner) (ReconcileResult, error) {
	cfg, api := r.Cfg, r.API
	state, err := loadOwnership(cfg)
	if err != nil {
		return ReconcileResult{}, err
	}
	oldFolders, oldDevices := map[string]struct{}{}, map[DeviceID]struct{}{}
	collect := func(state ownership) {
		for _, id := range state.Folders {
			oldFolders[id.s] = struct{}{}
		}
		for _, id := range state.Devices {
			oldDevices[id] = struct{}{}
		}
	}
	collect(state)
	interruptedFolders, interruptedDevices, err := r.InterruptedOwnership(state)
	if err != nil {
		return ReconcileResult{}, err
	}
	// The repair rewrites the state file; reload it so previousState records
	// what a retry will compare against.
	if state, err = loadOwnership(cfg); err != nil {
		return ReconcileResult{}, err
	}
	for id := range interruptedFolders {
		oldFolders[id] = struct{}{}
	}
	for id := range interruptedDevices {
		oldDevices[id] = struct{}{}
	}
	observed, err := readObserved(api)
	if err != nil {
		return ReconcileResult{}, err
	}
	desired, skipped, err := plan(currentUses(observed, oldFolders, oldDevices))
	if err != nil {
		return ReconcileResult{}, err
	}

	ownedFolders, ownedDevices := sortedKeys(oldFolders), deviceNames(oldDevices)
	seenFolders, seenDevices := sortedKeys(observed.folders), deviceNames(observed.devices)
	wantFolders, wantDevices := sortedKeys(folderKeySet(desired.Folders)), deviceNames(desired.Devices)
	if name, found := identityrule.Foreign(wantFolders, seenFolders, ownedFolders); found {
		return ReconcileResult{}, syncErr("Refusing to replace unmanaged Syncthing folder(s): %s", name)
	}
	if name, found := identityrule.Foreign(wantDevices, seenDevices, ownedDevices); found {
		return ReconcileResult{}, syncErr("Refusing to replace unmanaged Syncthing device(s): %s", name)
	}

	unprepared := r.prepareFolders(desired, observed)
	wantFolders, wantDevices = sortedKeys(folderKeySet(desired.Folders)), deviceNames(desired.Devices)
	generation, err := SyncthingGeneration(desired)
	if err != nil {
		return ReconcileResult{}, err
	}
	journal := reconcileJournal{SchemaVersion: journalVersion, Phase: phasePrepared, Generation: generation,
		PreviousState: state, Desired: desired, InterruptedDevices: sortedDeviceIDs(interruptedDevices)}
	for _, id := range sortedKeys(interruptedFolders) {
		journal.InterruptedFolders = append(journal.InterruptedFolders, FolderID{s: id})
	}
	if err := r.write(cfg.SyncthingJournalPath, journal); err != nil {
		return ReconcileResult{}, err
	}
	removedFolders, removedDevices := map[string]struct{}{}, map[DeviceID]struct{}{}
	// The reading above only picks what to look at: every request below is
	// decided on a reading taken for that request.
	for _, id := range ownedFolders {
		if !identityrule.MayDelete(id, ownedFolders, seenFolders, wantFolders) {
			continue
		}
		live, err := r.liveFolders()
		if err != nil {
			return ReconcileResult{}, err
		}
		if !slices.Contains(live, id) {
			removedFolders[id] = struct{}{}
			continue
		}
		ap, refusal := newRead().ApproveDeleteFolder(id, ownedFolders, live, wantFolders)
		if refusal != identityplan.Approved {
			return ReconcileResult{}, refused(refusal, id)
		}
		if err := api.DeleteFolder(ap); err != nil && HTTPStatus(err) != http.StatusNotFound {
			return ReconcileResult{}, err
		}
		removedFolders[id] = struct{}{}
	}
	var retained []DeviceID
	for _, name := range ownedDevices {
		if !identityrule.MayDelete(name, ownedDevices, seenDevices, wantDevices) {
			continue
		}
		id := DeviceID{s: name}
		live, err := r.liveDevices()
		if err != nil {
			return ReconcileResult{}, err
		}
		if !slices.Contains(live, name) {
			removedDevices[id] = struct{}{}
			continue
		}
		ap, refusal := newRead().ApproveDeleteDevice(name, ownedDevices, live, wantDevices)
		if refusal != identityplan.Approved {
			return ReconcileResult{}, refused(refusal, name)
		}
		err = api.DeleteDevice(ap)
		switch {
		case err == nil || HTTPStatus(err) == http.StatusNotFound:
			removedDevices[id] = struct{}{}
		case HTTPStatus(err) == http.StatusConflict:
			// An unmanaged folder still uses the device.
			fmt.Fprintf(cfg.stderr(), "nas-identity-sync: retaining %s: %s\n", id, err)
			retained = append(retained, id)
		default:
			return ReconcileResult{}, err
		}
	}
	for _, id := range sortedDeviceIDs(desired.Devices) {
		live, err := r.liveDevices()
		if err != nil {
			return ReconcileResult{}, err
		}
		ap, refusal := newRead().ApprovePutDevice(id.s, live, ownedDevices)
		if refusal == identityplan.Foreign {
			return ReconcileResult{}, syncErr("Refusing to replace unmanaged Syncthing device(s): %s", id)
		}
		if refusal != identityplan.Approved {
			return ReconcileResult{}, refused(refusal, id.s)
		}
		if err := api.PutDevice(ap, desired.Devices[id]); err != nil {
			return ReconcileResult{}, err
		}
	}
	for _, id := range sortedFolderIDs(desired.Folders) {
		live, err := r.liveFolders()
		if err != nil {
			return ReconcileResult{}, err
		}
		ap, refusal := newRead().ApprovePutFolder(id.s, live, ownedFolders)
		if refusal == identityplan.Foreign {
			return ReconcileResult{}, syncErr("Refusing to replace unmanaged Syncthing folder(s): %s", id)
		}
		if refusal != identityplan.Approved {
			return ReconcileResult{}, refused(refusal, id.s)
		}
		if err := api.PutFolder(ap, desired.Folders[id]); err != nil {
			return ReconcileResult{}, err
		}
	}
	journal.Phase = phaseMutated
	journal.RetainedDevices = retained
	if err := r.write(cfg.SyncthingJournalPath, journal); err != nil {
		return ReconcileResult{}, err
	}
	if err := VerifySyncthingConfiguration(api, desired, removedFolders, removedDevices); err != nil {
		return ReconcileResult{}, err
	}
	restart, err := api.RestartRequired()
	if err != nil {
		return ReconcileResult{}, err
	}
	if restart {
		ap, refusal := newRead().ApproveRestart(restart)
		if refusal != identityplan.Approved {
			return ReconcileResult{}, refused(refusal, "Syncthing")
		}
		if err := api.Restart(ap); err != nil {
			return ReconcileResult{}, err
		}
	}
	journal.Phase = phaseCommitted
	if err := r.write(cfg.SyncthingJournalPath, journal); err != nil {
		return ReconcileResult{}, err
	}
	if err := r.write(cfg.StatePath, ownershipOf(generation, desired, journal.RetainedDevices)); err != nil {
		return ReconcileResult{}, err
	}
	if err := removeFileDurable(cfg.SyncthingJournalPath.String()); err != nil {
		return ReconcileResult{}, err
	}
	return ReconcileResult{Folders: len(desired.Folders), Devices: len(desired.Devices),
		RemovedFolders: len(removedFolders), RemovedDevices: len(removedDevices), Skipped: skipped}, unprepared
}

// liveFolders and liveDevices read the identifiers Syncthing has now.
func (r *SyncthingReconciler) liveFolders() ([]string, error) {
	items, err := r.API.Folders()
	if err != nil {
		return nil, err
	}
	byID, err := foldersByID(items)
	if err != nil {
		return nil, err
	}
	return sortedKeys(byID), nil
}

func (r *SyncthingReconciler) liveDevices() ([]string, error) {
	items, err := r.API.Devices()
	if err != nil {
		return nil, err
	}
	byID, err := devicesByID(items)
	if err != nil {
		return nil, err
	}
	return deviceNames(byID), nil
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

func deviceNames[V any](m map[DeviceID]V) []string {
	out := make([]string, 0, len(m))
	for id := range m {
		out = append(out, id.s)
	}
	sort.Strings(out)
	return out
}
