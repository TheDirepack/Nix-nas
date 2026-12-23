package nassetup

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/firstrunrule"
	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// RecoveryGuidance is appended to every manual-recovery message.
const RecoveryGuidance = "Inspect `nas-setup status` from the console or SSH and repair the failed step. Then acknowledge the " +
	"recovery on Cockpit's First start page or with `nas-setup reconcile-first-run --note ...`, and reload " +
	"setup. Retrying uses the same administrator and KeePassXC passwords. To start over while no storage " +
	"exists yet, run `nas-setup abandon-first-run` as root instead."

var setupJournalStatuses = []string{"pending", "running", "resuming", "failed", "manual-recovery-required", "reconciled"}

type journalUnreadableError struct{ msg string }

func (e *journalUnreadableError) Error() string { return e.msg }

// journalView is the typed projection of the journal document that the
// opjournal package stores as a generic object. The projection happens once;
// a field of an unexpected type reads as its zero value, which no check
// accepts as a valid first-run journal.
type journalView struct {
	SchemaVersion   int
	Workflow        string
	Status          string
	Fingerprint     string
	CurrentStep     *string
	UpdatedAt       *int64
	StorageMutation string
	HasStorageStep  bool
	ConfigPath      string
	// EncryptStorage is the encryption choice the run started with.
	EncryptStorage *bool
	Verifier       *secret.Verifier
	// Started means a step ran, so the passwords may already be in use.
	Started bool
}

func viewJournal(raw map[string]any) *journalView {
	if raw == nil {
		return nil
	}
	view := &journalView{}
	if n, ok := integerOf(raw["schemaVersion"]); ok {
		view.SchemaVersion = int(n)
	}
	view.Workflow, _ = raw["workflow"].(string)
	view.Status, _ = raw["status"].(string)
	view.Fingerprint, _ = raw["fingerprint"].(string)
	if step, ok := raw["currentStep"].(string); ok {
		view.CurrentStep = &step
	}
	if n, ok := integerOf(raw["updatedAt"]); ok {
		view.UpdatedAt = &n
	}
	if metadata, ok := raw["metadata"].(map[string]any); ok {
		view.StorageMutation, _ = metadata["storageMutation"].(string)
		view.ConfigPath, _ = metadata["configPath"].(string)
		if encrypt, ok := metadata["encryptStorage"].(bool); ok {
			view.EncryptStorage = &encrypt
		}
		if _, present := metadata["storageMutation"]; present && view.StorageMutation == "" {
			view.StorageMutation = "?"
		}
	}
	if steps, ok := raw["steps"].(map[string]any); ok {
		view.Started = len(steps) > 0
		_, view.HasStorageStep = steps[firstrunrule.StepStorage].(map[string]any)
	}
	if verifier, ok := raw["passwordVerifier"].(map[string]any); ok {
		v := secret.Verifier{}
		v.Algorithm, _ = verifier["algorithm"].(string)
		v.Salt, _ = verifier["salt"].(string)
		v.Digest, _ = verifier["digest"].(string)
		view.Verifier = &v
	}
	return view
}

func integerOf(value any) (int64, bool) {
	switch t := value.(type) {
	case int:
		return int64(t), true
	case int64:
		return t, true
	case json.Number:
		n, err := t.Int64()
		return n, err == nil
	}
	return 0, false
}

func (v *journalView) firstRun() bool {
	return v != nil && v.SchemaVersion == 1 && v.Workflow == Workflow
}

// storageStarted reports that this run already mutated the storage, so the
// configured disks hold its pool and must never be offered for erasure again.
func (v *journalView) storageStarted() bool {
	return v.firstRun() && v.Status != "cancelled" && firststartrule.Started(v.StorageMutation, v.HasStorageStep)
}

// journalSummary is the non-secret state of an unfinished first run; step
// errors stay in the journal.
type journalSummary struct {
	SchemaVersion   int     `json:"schemaVersion"`
	Workflow        string  `json:"workflow"`
	Status          string  `json:"status"`
	Step            *string `json:"step"`
	UpdatedAt       *int64  `json:"updatedAt"`
	StorageMutation string  `json:"storageMutation,omitempty"`
	EncryptStorage  *bool   `json:"encryptStorage,omitempty"`
}

func summarize(view *journalView) *journalSummary {
	if view == nil || view.Status == "complete" || view.Status == "cancelled" {
		return nil
	}
	summary := &journalSummary{
		SchemaVersion: view.SchemaVersion, Workflow: view.Workflow, Status: view.Status,
		Step: view.CurrentStep, UpdatedAt: view.UpdatedAt, EncryptStorage: view.EncryptStorage,
	}
	if view.CurrentStep != nil && *view.CurrentStep == firstrunrule.StepStorage && view.StorageMutation != "" {
		summary.StorageMutation = view.StorageMutation
	}
	return summary
}

func (j *journalSummary) firstRun() bool {
	return j != nil && j.SchemaVersion == 1 && j.Workflow == Workflow
}

// position is the verified-rule view of j; a nil summary is no first run.
func (j *journalSummary) position() setuprule.JournalPosition {
	if j == nil {
		return setuprule.JournalPosition{}
	}
	position := setuprule.JournalPosition{FirstRun: j.firstRun(), Status: j.Status}
	if j.Step != nil {
		position.Step = *j.Step
	}
	return position
}

func storageInterrupted(j *journalSummary) bool { return j.position().StorageInterrupted() }

// setupJournalBlocker explains why a worker would refuse this journal, or
// returns "" when submission can resume it.
func setupJournalBlocker(summary *journalSummary) string {
	if summary == nil {
		return ""
	}
	if !summary.firstRun() {
		return "The first-run journal belongs to another operation or an unsupported version."
	}
	if !slices.Contains(setupJournalStatuses, summary.Status) {
		return "The first-run journal has an unrecognized status " + strconv.Quote(summary.Status) + "."
	}
	if !summary.position().Blocked() {
		return ""
	}
	step := "final verification"
	if summary.Step != nil && *summary.Step != "" {
		step = *summary.Step
	}
	return "Setup stopped at " + step + " and needs manual recovery."
}

// loadJournal reads the first-run journal as a typed view plus the raw
// document the opjournal package mutates.
func (s *Setup) loadJournal() (*journalView, map[string]any, error) {
	raw, err := opjournal.LoadJSON(s.Cfg.JournalPath)
	return viewJournal(raw), raw, err
}

// loadSetupJournal reads the root-only journal, escalating only for a
// non-root local administrator.
func (s *Setup) loadSetupJournal() (*journalView, error) {
	if _, err := s.ReadFile(s.Cfg.JournalPath); err == nil || s.Euid() == 0 || !errors.Is(err, fs.ErrPermission) {
		view, _, err := s.loadJournal()
		return view, err
	}
	completed, err := s.runRootNoninteractive([]string{"cat", "--", s.Cfg.JournalPath}, RunOpts{NoCheck: true, Timeout: StatusStorageProbeSeconds * time.Second})
	if err != nil {
		return nil, &journalUnreadableError{err.Error()}
	}
	if completed.ReturnCode != 0 {
		detail := strings.TrimSpace(completed.Stderr)
		if detail == "" {
			detail = "privileged read of the first-run journal is unavailable"
		}
		return nil, &journalUnreadableError{detail}
	}
	if strings.TrimSpace(completed.Stdout) == "" {
		return nil, nil
	}
	var raw map[string]any
	decoded, err := nascommon.JSONLoads(completed.Stdout)
	if err == nil {
		var ok bool
		raw, ok = decoded.(map[string]any)
		if !ok {
			err = errors.New("not an object")
		}
	}
	if err != nil {
		return nil, &opjournal.JournalError{Msg: "Invalid operation journal: " + s.Cfg.JournalPath}
	}
	return viewJournal(raw), nil
}

type manualRecovery struct {
	Required bool   `json:"required"`
	Message  string `json:"message"`
}

// firstStartJobRecovery reports whether a failed job left a journal that
// blocks a plain retry.
func (s *Setup) firstStartJobRecovery() (*journalSummary, *manualRecovery) {
	view, _, err := s.loadJournal()
	if err != nil {
		return nil, &manualRecovery{true, err.Error() + ". " + RecoveryGuidance}
	}
	summary := summarize(view)
	if blocker := setupJournalBlocker(summary); blocker != "" {
		return summary, &manualRecovery{true, blocker + " " + RecoveryGuidance}
	}
	return summary, nil
}

func baseStatus(status, configSource string) firstStartStatus {
	return firstStartStatus{SchemaVersion: setupconfig.SchemaVersion, Status: status, ConfigPath: configSource}
}

func completionStatus(state stateStatus, configSource string) firstStartStatus {
	result := baseStatus(state.Status, configSource)
	result.PlanDigest, result.CompletedAt, result.ProvisioningComplete = state.PlanDigest, state.CompletedAt, true
	result.Verification = "preflight-skipped"
	result.Message = "Initial setup completed without final preflight verification."
	if state.Status == "complete" {
		result.Verification = "preflight-passed"
		result.Message = "Initial appliance setup is complete."
	}
	return result
}

func (s *Setup) firstStartStatus(configSource string) (firstStartStatus, error) {
	problem := func(status, message string) (firstStartStatus, error) {
		result := baseStatus(status, configSource)
		result.Message = message
		return result, nil
	}
	state, err := s.readStateStatus()
	if err != nil {
		return problem("state-invalid", err.Error())
	}
	setupComplete := state != nil && (state.Status == "complete" || state.Status == "complete-unverified")
	if s.Cfg.RequireEnrollment && state != nil && !setupComplete {
		return problem("state-invalid", "Setup state has an unsupported status. Recover it from the console or SSH.")
	}
	var journal *journalSummary
	storageStarted := false
	if !setupComplete {
		// A journal the worker would refuse outranks plan problems: creating or
		// editing a plan cannot proceed until the recorded run is recovered.
		view, err := s.loadSetupJournal()
		var unreadable *journalUnreadableError
		var invalid *opjournal.JournalError
		switch {
		case errors.As(err, &unreadable):
			return problem("journal-unreadable", "The root-only first-run journal could not be read ("+unreadable.msg+"). "+
				"Run this command as root or as the configured local administrator with sudo.")
		case errors.As(err, &invalid):
			return problem("journal-invalid", invalid.Msg+". Repair it from the console or SSH before setup can continue.")
		case err != nil:
			return firstStartStatus{}, err
		}
		if view == nil {
			if err := s.requireFreshEnrollment(); err != nil {
				return problem("manual-recovery-required", err.Error())
			}
		}
		journal = summarize(view)
		storageStarted = view.storageStarted()
		if blocker := setupJournalBlocker(journal); blocker != "" {
			result := baseStatus("manual-recovery-required", configSource)
			result.SetupJournal = journal
			result.Message = blocker + " " + RecoveryGuidance
			return result, nil
		}
	}
	if _, err := os.Stat(configSource); err != nil {
		return problem("configuration-missing", "Create the storage plan in the first-start wizard, or supply a reviewed first-run JSON file.")
	}
	config, err := s.readConfigSource(configSource)
	if err == nil {
		err = s.validateServiceRequest(config.Services)
	}
	if err != nil {
		return problem("configuration-invalid", err.Error())
	}
	if setupComplete {
		return s.completedFirstStartStatus(configSource, config, state)
	}
	storage := config.Storage
	poolPresent, err := s.poolExists(StatusStorageProbeSeconds * time.Second)
	if err != nil {
		return firstStartStatus{}, err
	}
	// The pool of an interrupted run is not imported after a reboot; its disks
	// hold data, so they are neither reviewed nor confirmed for erasure again.
	destructive := storage.CreatePool && !poolPresent && !storageStarted
	reviewed, planDigest, err := s.setupPlan(config, destructive)
	if err != nil {
		result, _ := problem("configuration-invalid", err.Error())
		result.PlanReplaceable = journal == nil
		return result, nil
	}
	accounts, services, preflight := len(config.Accounts), len(config.Services), config.RunPreflight
	result := baseStatus("ready", configSource)
	result.Message = "Enter the KeePassXC database password in Cockpit to continue setup."
	result.PlanDigest = planDigest.String()
	result.SetupJournal = journal
	result.RequiresPassword = true
	result.RequiresDestructiveConfirmation = &destructive
	result.Storage = &statusStorage{
		Pool: s.Cfg.ZFSPool, Dataset: s.Cfg.ZFSDataset, PoolPresent: poolPresent, CreatePool: storage.CreatePool,
		Topology: storage.Topology, Devices: append([]string{}, storage.Devices...),
		WipeDevices: storage.WipeDevices, Ashift: storage.Ashift, Encryption: s.fixedEncryption(journal, poolPresent),
	}
	if destructive {
		result.Storage.DeviceIdentities = statusIdentities(reviewed.Storage.Devices)
	}
	result.PlanReplaceable = journal == nil
	result.AccountCount, result.ServiceCount, result.RunPreflight = &accounts, &services, &preflight
	return result, nil
}

// stateStatus is the part of the completion state the status path reads.
type stateStatus struct {
	Status      string `json:"status"`
	PlanDigest  string `json:"planDigest"`
	CompletedAt *int64 `json:"completedAt"`
}

// readStateStatus returns nil for an absent state file.
func (s *Setup) readStateStatus() (*stateStatus, error) {
	raw, err := os.ReadFile(s.Cfg.StatePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("Unreadable setup state: " + s.Cfg.StatePath)
	}
	var state stateStatus
	if err := decodeLenient(raw, &state); err != nil {
		return nil, errors.New("Invalid setup state: " + s.Cfg.StatePath)
	}
	return &state, nil
}

func (s *Setup) completedFirstStartStatus(configSource string, config *setupconfig.Config, state *stateStatus) (firstStartStatus, error) {
	planDigest, err := s.configurationDigest(config)
	if err != nil {
		return firstStartStatus{}, err
	}
	if state.PlanDigest != planDigest.String() {
		result := baseStatus("configuration-changed", configSource)
		result.PlanDigest, result.PreviousPlanDigest = planDigest.String(), state.PlanDigest
		result.Message = "The normalized first-start configuration changed after setup; review and reconcile the new plan."
		return result, nil
	}
	health, err := s.setupAuthorityHealth(config)
	if err != nil {
		return firstStartStatus{}, err
	}
	result := completionStatus(*state, configSource)
	result.AuthorityHealth = &health
	active, err := s.protectedServicesActive()
	if err == nil {
		result.ProtectedServicesActive = &active
	}
	if !health.OK {
		result.Status = "state-drift"
		result.Message = "Setup state exists, but one or more appliance authorities no longer satisfy it."
	}
	return result, nil
}

// fixedEncryption is the encryption choice that is already made: by the
// interrupted run, by this build, or by the existing dataset. Nil leaves it to
// the operator.
func (s *Setup) fixedEncryption(journal *journalSummary, poolPresent bool) *bool {
	fixed := false
	switch {
	case journal != nil && journal.EncryptStorage != nil:
		return journal.EncryptStorage
	case !s.Cfg.ZFSEncryption:
		return &fixed
	case poolPresent:
		if exists, err := s.datasetExists(StatusStorageProbeSeconds * time.Second); err == nil && exists {
			fixed = s.managedDatasetEncrypted()
			return &fixed
		}
	}
	return nil
}

// statusIdentities is the review-time disk identity the confirmation digest
// covers, so the operator can compare it with the devices on the host.
func statusIdentities(devices []setuprule.DeviceIdentity) []statusDeviceIdentity {
	identities := make([]statusDeviceIdentity, 0, len(devices))
	for _, device := range devices {
		identities = append(identities, statusDeviceIdentity{
			Path: device.Path, MajorMinor: device.MajorMinor, DiskSeq: device.DiskSeq, Size: device.Size,
		})
	}
	return identities
}

// publishFirstStartStatus writes the world-readable first-start status.
func (s *Setup) publishFirstStartStatus(status firstStartStatus) error {
	if s.Euid() == 0 {
		return opjournal.AtomicWriteJSON(s.Cfg.FirstStartStatusPath, status, 0o644)
	}
	encoded, err := nascommon.MarshalIndentJSON(status)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp("", "nas-first-start-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if _, err := s.runRoot([]string{"install", "-d", "-m", "0755", filepath.Dir(s.Cfg.FirstStartStatusPath)}, RunOpts{}); err != nil {
		return err
	}
	_, err = s.runRoot([]string{"install", "-m", "0644", "-o", "root", "-g", "root", temporary.Name(), s.Cfg.FirstStartStatusPath}, RunOpts{})
	return err
}

func (s *Setup) prepareFirstStart(configSource string) (firstStartStatus, error) {
	status, err := s.firstStartStatus(configSource)
	if err != nil {
		return firstStartStatus{}, err
	}
	if status.Status == "ready" {
		if err := nascommon.FsyncDirectory(filepath.Dir(configSource)); err != nil {
			return firstStartStatus{}, err
		}
	}
	return status, s.publishFirstStartStatus(status)
}

// requireIdleStorageHost refuses while a storage mutation may still be running.
func (s *Setup) requireIdleStorageHost() error {
	units, err := s.runRoot([]string{"systemctl", "list-units", "--plain", "--no-legend", "--no-pager", "nas-storage-host-*.service"}, RunOpts{})
	if err != nil {
		return err
	}
	if strings.TrimSpace(units.Stdout) != "" {
		return setupErrorf("Wait for the first-start storage units to stop first")
	}
	return nil
}

type reconcileResult struct {
	OK               bool    `json:"ok"`
	Journal          string  `json:"journal"`
	Status           string  `json:"status"`
	FirstStartStatus *string `json:"firstStartStatus"`
	Message          string  `json:"message"`
}

func (s *Setup) reconcileFirstRun(note string) (reconcileResult, error) {
	view, raw, err := s.loadJournal()
	if err != nil {
		return reconcileResult{}, err
	}
	if summary := summarize(view); summary != nil && storageInterrupted(summary) {
		if err := s.requireIdleStorageHost(); err != nil {
			return reconcileResult{}, err
		}
		if firststartrule.ReconcilePoolRequired(summary.StorageMutation) {
			exists, err := s.poolExists(defaultProbe)
			if err != nil {
				return reconcileResult{}, err
			}
			if !exists {
				return reconcileResult{}, setupErrorf("Recover or import the original ZFS pool %s before acknowledging storage recovery", s.Cfg.ZFSPool)
			}
		}
		if summary.Status == "running" {
			metadata, ok := raw["metadata"].(map[string]any)
			if !ok {
				metadata = map[string]any{}
				raw["metadata"] = metadata
			}
			if _, set := metadata["storageMutation"]; !set {
				metadata["storageMutation"] = firststartrule.MutationCreate
			}
			journal := &opjournal.OperationJournal{Path: s.Cfg.JournalPath, Value: raw}
			if err := journal.FailStep(firstrunrule.StepStorage, "Storage mutation was interrupted", true); err != nil {
				return reconcileResult{}, err
			}
		}
	}
	journal, err := opjournal.AcknowledgeManualRecovery(s.Cfg.JournalPath, Workflow, note)
	if err != nil {
		return reconcileResult{}, err
	}
	var republished *string
	if configPath := viewJournal(journal.Value).ConfigPath; configPath != "" {
		if status, err := s.prepareFirstStart(configPath); err != nil {
			s.progress("acknowledged recovery but could not republish first-start status: %v", err)
		} else {
			republished = &status.Status
		}
	}
	return reconcileResult{OK: true, Journal: s.Cfg.JournalPath, Status: viewJournal(journal.Value).Status, FirstStartStatus: republished,
		Message: "Manual recovery was acknowledged. Re-run first-run with the original inputs to resume."}, nil
}

type statusKeepass struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
}

// statusDocument is the `nas-setup status` report. Documents of other tools
// are carried verbatim.
type statusDocument struct {
	SchemaVersion        int             `json:"schemaVersion"`
	KeepassDatabase      statusKeepass   `json:"keepassDatabase"`
	RuntimeSecretsActive bool            `json:"runtimeSecretsActive"`
	PoolPresent          bool            `json:"poolPresent"`
	DatasetPresent       bool            `json:"datasetPresent"`
	SetupState           json.RawMessage `json:"setupState"`
	SetupJournal         json.RawMessage `json:"setupJournal"`
	FirstStart           json.RawMessage `json:"firstStart"`
	Identity             json.RawMessage `json:"identity,omitempty"`
	ManagedServices      json.RawMessage `json:"managedServices,omitempty"`
}

func errorDocument(message string) json.RawMessage {
	encoded, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{message})
	return encoded
}

func invalidDocument(path string) json.RawMessage {
	encoded, _ := json.Marshal(struct {
		Status string `json:"status"`
		Error  string `json:"error"`
	}{"invalid", "Invalid setup document: " + path})
	return encoded
}

func (s *Setup) fileDocument(path string) (json.RawMessage, error) {
	// #nosec G304 -- path is the configured setup status or recovery journal.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return jsonObject(string(raw))
}

func (s *Setup) statusReport() (statusDocument, error) {
	pool, err := s.poolExists(defaultProbe)
	if err != nil {
		return statusDocument{}, err
	}
	dataset, err := s.datasetExists(defaultProbe)
	if err != nil {
		return statusDocument{}, err
	}
	_, statErr := os.Stat(s.Cfg.KeepassDatabase)
	report := statusDocument{
		SchemaVersion: setupconfig.SchemaVersion, KeepassDatabase: statusKeepass{s.Cfg.KeepassDatabase, statErr == nil},
		RuntimeSecretsActive: s.runtimeSecretsReady(), PoolPresent: pool, DatasetPresent: dataset,
	}
	for _, item := range []struct {
		target  *json.RawMessage
		path    string
		invalid bool
	}{{&report.FirstStart, s.Cfg.FirstStartStatusPath, true}, {&report.SetupState, s.Cfg.StatePath, false}} {
		value, err := s.fileDocument(item.path)
		switch {
		case err == nil:
			*item.target = value
		case item.invalid && !errors.Is(err, fs.ErrNotExist):
			*item.target = invalidDocument(item.path)
		}
	}
	// The journal carries the salted password verifier. Browser-facing status
	// exposes only the summary, never the raw document.
	view, journalErr := s.loadSetupJournal()
	switch {
	case journalErr == nil:
		if summary := summarize(view); summary != nil {
			encoded, err := json.Marshal(summary)
			if err != nil {
				return statusDocument{}, err
			}
			report.SetupJournal = encoded
		}
	case !errors.Is(journalErr, fs.ErrNotExist):
		report.SetupJournal = invalidDocument(s.Cfg.JournalPath)
	}
	if !report.RuntimeSecretsActive {
		return report, nil
	}
	for _, authority := range []struct {
		target  *json.RawMessage
		command []string
	}{{&report.Identity, []string{"nas-identity-sync", "status"}}, {&report.ManagedServices, []string{s.Cfg.ManagedServicesControl, "status"}}} {
		completed, err := s.runRootNoninteractive(authority.command, RunOpts{NoCheck: true})
		if err != nil {
			return statusDocument{}, err
		}
		switch {
		case completed.ReturnCode != 0:
			detail := strings.TrimSpace(completed.Stderr)
			if detail == "" {
				detail = "command exited " + strconv.Itoa(completed.ReturnCode)
			}
			*authority.target = errorDocument(detail)
		case strings.TrimSpace(completed.Stdout) == "":
			*authority.target = errorDocument("command returned no JSON")
		default:
			value, err := jsonObject(completed.Stdout)
			if err != nil {
				value = errorDocument("invalid JSON")
			}
			*authority.target = value
		}
	}
	return report, nil
}

// completedSetupReport returns the persisted completed state. Only an absent
// state file means setup has not completed: unreadable or corrupt state is
// fatal because treating it as absent would restart setup over an
// initialized system and rewrite its authority.
func (s *Setup) completedSetupReport() (*setupReport, error) {
	raw, err := os.ReadFile(s.Cfg.StatePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, setupErrorf("Setup state %s is unreadable: %v", s.Cfg.StatePath, err)
	}
	var status stateStatus
	if err := decodeLenient(raw, &status); err != nil {
		return nil, setupErrorf("Setup state %s is corrupt: %v", s.Cfg.StatePath, err)
	}
	if status.Status != "complete" && status.Status != "complete-unverified" {
		return nil, setupErrorf("Setup state %s has unsupported status %q", s.Cfg.StatePath, status.Status)
	}
	var report setupReport
	if err := decodeLenient(raw, &report); err != nil {
		return nil, setupErrorf("Setup state %s is corrupt: %v", s.Cfg.StatePath, err)
	}
	return &report, nil
}

func (s *Setup) completionFromJournal() (*setupReport, error) {
	view, raw, err := s.loadJournal()
	if err != nil || view == nil {
		return nil, err
	}
	journal := &opjournal.OperationJournal{Path: s.Cfg.JournalPath, Value: raw}
	pending, hasPending := raw["pendingCompletion"]
	final := journal.StepComplete("final-state")
	if view.Status != "complete" && !hasPending && !final {
		return nil, nil
	}
	if !view.firstRun() {
		return nil, setupErrorf("Setup completion evidence belongs to another operation; recover it explicitly")
	}
	var evidence any
	switch view.Status {
	case "complete":
		if !final {
			return nil, setupErrorf("Completed first-run journal lacks a final-state checkpoint; recover it explicitly")
		}
		evidence = raw["result"]
	case "pending", "running", "resuming", "reconciled", "failed":
		evidence = pending
		if final {
			evidence = journal.Result("final-state")
		}
	default:
		return nil, setupErrorf("First-run completion stopped at %q; acknowledge manual recovery before retrying", view.Status)
	}
	if view.Status == "failed" && (view.CurrentStep == nil || *view.CurrentStep != "final-state") {
		return nil, setupErrorf("First-run completion stopped before final-state; acknowledge manual recovery before retrying")
	}
	if value, ok := evidence.(map[string]any); ok {
		if redacted, _ := value["identityRuntimeToken"].(string); redacted == naslog.Redacted {
			// The journal redacts the report field by name. Its own step
			// records only whether installation succeeded, never the token.
			tokenStep, _ := journal.Result("identity-runtime-token").(map[string]any)
			if installed, ok := tokenStep["installed"].(bool); ok && journal.StepComplete("identity-runtime-token") {
				value = maps.Clone(value)
				value["identityRuntimeToken"] = tokensInstalled{Installed: installed}
				evidence = value
			}
		}
	}
	encoded, err := json.Marshal(evidence)
	var report setupReport
	if err != nil || decodeLenient(encoded, &report) != nil ||
		report.SchemaVersion != setupconfig.SchemaVersion || report.PlanDigest.String() == "" || report.CompletedAt <= 0 ||
		(report.Status != "complete" && report.Status != "complete-unverified") ||
		report.Preflight != (report.Status == "complete") {
		return nil, setupErrorf("Completed first-run journal does not contain a usable completion report; recover it explicitly")
	}
	metadata, _ := raw["metadata"].(map[string]any)
	digest, _ := metadata["planDigest"].(string)
	if digest != report.PlanDigest.String() {
		return nil, setupErrorf("Completed first-run journal contains conflicting plan evidence; recover it explicitly")
	}
	if final {
		step, _ := journal.Result("final-state").(map[string]any)
		if stepDigest, _ := step["planDigest"].(string); stepDigest != digest {
			return nil, setupErrorf("Completed first-run journal contains conflicting final-state evidence; recover it explicitly")
		}
	}
	return &report, nil
}

// finishInterruptedSetupJournal finishes the journal left open when the
// process died after the final state write. Refusing would wedge setup and
// re-running it would rewrite initialized state.
func (s *Setup) finishInterruptedSetupJournal(report *setupReport) error {
	view, raw, err := s.loadJournal()
	if err != nil {
		return setupErrorf("%s", err.Error())
	}
	if view == nil {
		return nil
	}
	if !view.firstRun() {
		return setupErrorf("Setup state is complete but %s belongs to another operation; reconcile it", s.Cfg.JournalPath)
	}
	metadata, _ := raw["metadata"].(map[string]any)
	if digest, present := metadata["planDigest"]; present {
		if value, ok := digest.(string); !ok || value != report.PlanDigest.String() {
			return setupErrorf("First-run journal does not match the completed setup report; inspect the journal and recover explicitly")
		}
	}
	if view.Status == "complete" {
		value, _ := raw["result"].(map[string]any)
		if digest, present := value["planDigest"]; present {
			if text, ok := digest.(string); !ok || text != report.PlanDigest.String() {
				return setupErrorf("Completed first-run journal does not match the setup report; recover it explicitly")
			}
		}
		return nil
	}
	if !firstrunrule.FinishInterrupted(view.Status) &&
		view.Status != "reconciled" &&
		!(view.Status == "failed" && view.CurrentStep != nil && *view.CurrentStep == firstrunrule.StepFinal) {
		return setupErrorf("Setup state is complete but %s stopped at %q; acknowledge manual recovery before retrying", s.Cfg.JournalPath, view.Status)
	}
	journal := &opjournal.OperationJournal{Path: s.Cfg.JournalPath, Value: raw}
	pending, _ := raw["pendingCompletion"].(map[string]any)
	pendingDigest, _ := pending["planDigest"].(string)
	if view.Status == "reconciled" || view.Status == "failed" {
		if _, validDigest := metadata["planDigest"].(string); !validDigest ||
			(!journal.StepComplete("final-state") && pendingDigest != report.PlanDigest.String() &&
				(view.CurrentStep == nil || *view.CurrentStep != "final-state")) {
			return setupErrorf("Acknowledged journal does not match the completed setup report; inspect the journal and recover explicitly")
		}
	}
	value, err := toAny(report)
	if err != nil {
		return err
	}
	if !journal.StepComplete("final-state") {
		// The published completion report is the authority for the window
		// between the state write and the final-state record.
		if err := journal.CompleteStep("final-state", value); err != nil {
			return err
		}
	}
	delete(journal.Value, "pendingCompletion")
	return journal.Complete(value)
}

// rejectCompletedFirstRun refuses to initialize an appliance again. Both
// durable authorities are checked: the final state can be missing after a
// crash while the journal is already complete, or the state can be published
// just before the journal's completion record.
func (s *Setup) rejectCompletedFirstRun() error {
	const completed = "Appliance first-run already completed; refusing to recreate the KeePassXC database " +
		"or replay initial identity/storage mutations. Use normal administration or explicit recovery."
	state, stateErr := s.readStateStatus()
	var view *journalView
	var raw map[string]any
	var journalErr error
	if stateErr == nil && state == nil {
		view, raw, journalErr = s.loadJournal()
	}
	journalComplete := view != nil && view.Status == "complete"
	// A completed journal blocks re-entry whatever workflow it names: a
	// rewritten or truncated workflow must not turn the durable proof into
	// permission to recreate the KeePassXC database.
	identityOK := journalComplete && view.SchemaVersion == 1 && view.Workflow != ""
	switch firstrunrule.Admit(stateErr != nil, state != nil, state != nil && (state.Status == "complete" || state.Status == "complete-unverified"),
		journalErr != nil, journalComplete, identityOK) {
	case firstrunrule.Proceed:
		// The code after the switch admits the run.
	case firstrunrule.StateUnreadable:
		return setupErrorf("Cannot verify first-run state safety at %s: %v", s.Cfg.StatePath, stateErr)
	case firstrunrule.StateUnsupported:
		return setupErrorf("Cannot verify first-run state safety at %s: unsupported status", s.Cfg.StatePath)
	case firstrunrule.JournalUnreadable:
		return setupErrorf("Cannot verify first-run journal safety at %s: %v", s.Cfg.JournalPath, journalErr)
	case firstrunrule.JournalUnsupported:
		return setupErrorf("Cannot verify first-run journal safety at %s: unsupported journal identity", s.Cfg.JournalPath)
	case firstrunrule.StateComplete, firstrunrule.JournalComplete:
		return setupErrorf("%s", completed)
	}
	if view != nil {
		if view.SchemaVersion != 1 || view.Workflow != Workflow {
			return setupErrorf("Cannot verify first-run journal safety at %s: unsupported journal identity", s.Cfg.JournalPath)
		}
		switch view.Status {
		case "pending", "running", "resuming", "failed", "manual-recovery-required", "reconciled", "cancelled", "complete":
		default:
			return setupErrorf("Cannot verify first-run journal safety at %s: unsupported journal status", s.Cfg.JournalPath)
		}
		journal := &opjournal.OperationJournal{Path: s.Cfg.JournalPath, Value: raw}
		_, pendingCompletion := raw["pendingCompletion"]
		if pendingCompletion || journal.StepComplete(firstrunrule.StepFinal) ||
			(view.CurrentStep != nil && *view.CurrentStep == firstrunrule.StepFinal) {
			return setupErrorf("%s", completed)
		}
		return nil
	}
	return s.requireFreshEnrollment()
}

// toAny converts a typed document to the generic form opjournal stores.
func toAny(value any) (any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return nascommon.JSONLoads(string(encoded))
}
