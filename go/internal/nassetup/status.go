package nassetup

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournalrule"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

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
	result.Message = "Initial appliance setup is complete."
	return result
}

func (s *Setup) firstStartStatus(configSource string) (firstStartStatus, error) {
	// Set once the journal has been read.
	var passwords firststartrule.PasswordMode
	problem := func(status, message string) (firstStartStatus, error) {
		result := baseStatus(status, configSource)
		result.Message = message
		result.PasswordMode = passwords
		return result, nil
	}
	state, err := s.readStateStatus()
	if err != nil {
		return problem("state-invalid", err.Error())
	}
	if state != nil && state.Status == "complete" {
		// The plan was a one-time input: neither a later edit nor the health of
		// the appliance, which nas-doctor checks, changes what setup did.
		return completionStatus(*state, configSource), nil
	}
	if s.Cfg.RequireEnrollment && state != nil {
		return problem("state-invalid", "Setup state has an unsupported status. Recover it from the console or SSH.")
	}
	// A journal the worker would refuse outranks plan problems: creating or
	// editing a plan cannot proceed until the recorded run is recovered.
	view, err := s.loadSetupJournal()
	var unreadable *journalUnreadableError
	var invalid *opjournal.JournalError
	switch {
	case errors.As(err, &unreadable):
		return problem("journal-unreadable", "The root-only first-start journal could not be read ("+unreadable.msg+"). "+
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
	journal := summarize(view)
	storageStarted := view.storageStarted()
	passwords = view.passwordMode()
	// Ahead of manual recovery: acknowledging it would not let this run resume.
	// A journal of another version or status keeps its own diagnosis.
	if passwords == firststartrule.BlockedPasswords && journal.firstStart() && view.state() != opjournalrule.Unknown {
		result, err := problem("journal-invalid", unverifiedJournal+". To start over, run `sudo nas-setup abandon-first-start` "+
			"on the console; it refuses once storage or accounts were created.")
		result.SetupJournal = journal
		return result, err
	}
	if blocker := setupJournalBlocker(journal); blocker != "" {
		result, err := problem("manual-recovery-required", blocker+" "+RecoveryGuidance)
		result.SetupJournal = journal
		return result, err
	}
	if _, err := os.Stat(configSource); err != nil {
		return problem("configuration-missing", "Create the storage plan in the first-start wizard, or supply a reviewed first-start JSON file.")
	}
	config, err := s.readConfigSource(configSource)
	if err != nil {
		return problem("configuration-invalid", err.Error())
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
	accounts := len(config.Accounts)
	result := baseStatus("ready", configSource)
	result.Message = "Setup is ready to run. Open the setup wizard to continue."
	result.PlanDigest = planDigest.String()
	result.SetupJournal = journal
	result.PasswordMode = passwords
	result.RequiresPassword = true
	result.RequiresDestructiveConfirmation = &destructive
	result.Storage = &statusStorage{
		Backend: s.Cfg.StorageBackend, Pool: s.Cfg.StoragePool, Dataset: s.Cfg.StorageVolume, PoolPresent: poolPresent, CreatePool: storage.CreatePool,
		Topology: storage.Topology, Devices: append([]string{}, storage.Devices...),
		WipeDevices: storage.WipeDevices, Ashift: storage.Ashift, Encryption: s.fixedEncryption(journal, poolPresent),
	}
	if destructive {
		result.Storage.DeviceIdentities = statusIdentities(reviewed.Storage.Devices)
	}
	result.PlanReplaceable = journal == nil
	result.AccountCount = &accounts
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
	case !storageplanrule.AllowEncryption(s.Cfg.StorageBackend, true):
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
	StorageError         string          `json:"storageError,omitempty"`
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
	dataset := false
	if err == nil {
		dataset, err = s.datasetExists(defaultProbe)
	}
	_, statErr := os.Stat(s.Cfg.KeepassDatabase)
	report := statusDocument{
		SchemaVersion: setupconfig.SchemaVersion, KeepassDatabase: statusKeepass{s.Cfg.KeepassDatabase, statErr == nil},
		RuntimeSecretsActive: s.runtimeSecretsReady(), PoolPresent: pool, DatasetPresent: dataset,
	}
	if err != nil {
		report.StorageError = err.Error()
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
