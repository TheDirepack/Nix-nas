// Package nasdoctor produces the machine-readable appliance authority, drift
// and recovery report behind nas-doctor.
package nasdoctor

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/cloudsync"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nasstate"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/osupdate"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// Status is the outcome of one check.
type Status string

const (
	OK            Status = "ok"
	Info          Status = "info"
	Warning       Status = "warning"
	Critical      Status = "critical"
	Indeterminate Status = "indeterminate"
)

// Check is one diagnostic result.
type Check struct {
	ID          string      `json:"id"`
	Area        string      `json:"area"`
	Status      Status      `json:"status"`
	Observation Observation `json:"observation,omitempty"`
	Summary     string      `json:"summary"`
	Detail      *string     `json:"detail"`
	Remediation *string     `json:"remediation"`
}

func check(id string, status Status, summary string) Check {
	return Check{ID: id, Status: status, Summary: summary}
}

func (c Check) detail(text string) Check      { c.Detail = &text; return c }
func (c Check) remediation(text string) Check { c.Remediation = &text; return c }

// Config selects every file the doctor reads.
type Config struct {
	VersionFile      string
	SetupState       string
	Update           osupdate.Paths
	Ready            string
	TokenWarning     string
	StorageBackend   storageplanrule.Backend
	StorageRoot      string
	Pool             string
	Dataset          string
	StorageRecord    string
	SetupJournal     string
	FirstStart       string
	ManagedSpec      string
	ManagedSchema    string
	Platform         string
	PlatformFallback string
	Effective        string
	OperationGroup   string
	CompilerPath     string
	CloudSync        string
	InheritedToken   bool
	// AlertsOff says that no failure of this NAS is sent anywhere.
	AlertsOff bool
	// Database is the password database, and DatabaseCopy the record of its last
	// copy outside the NAS.
	Database     string
	DatabaseCopy string
	State        nasstate.Config
}

// Getenv looks up one environment variable.
type Getenv = nasstate.Getenv

// ConfigFromEnv applies the NAS_* environment over the installed defaults.
func ConfigFromEnv(getenv Getenv) (Config, error) {
	state, err := nasstate.ConfigFromEnv(getenv)
	if err != nil {
		return Config{}, err
	}
	pick := func(key, fallback string) string {
		if value, ok := getenv(key); ok && value != "" {
			return value
		}
		return fallback
	}
	token, _ := getenv(oplock.CoordinationTokenEnv)
	alerting, _ := getenv("NAS_ALERTING")
	return Config{
		VersionFile:      pick("NAS_VERSION_FILE", "VERSION"),
		SetupState:       pick("NAS_SETUP_STATE", "/var/lib/nas-setup/state.json"),
		Update:           osupdate.DefaultPaths(),
		Ready:            pick("NAS_SECRETS_READY", "/run/nas-secrets/ready"),
		TokenWarning:     pick("NAS_AUTHENTIK_TOKEN_WARNING", "/run/nas-secrets/authentik-token-warning"),
		StorageBackend:   storageplanrule.Backend(pick("NAS_STORAGE_BACKEND", string(storageplanrule.ZFS))),
		StorageRoot:      pick("NAS_STORAGE_ROOT", ""),
		Pool:             pick("NAS_ZFS_POOL", ""),
		Dataset:          pick("NAS_ZFS_DATASET", ""),
		StorageRecord:    pick("NAS_STORAGE_RECORD", storage.RecordPath),
		CloudSync:        pick(cloudsync.PolicyEnv, cloudsync.DefaultPolicyPath),
		SetupJournal:     pick("NAS_SETUP_JOURNAL", "/var/lib/nas-setup/first-start-journal.json"),
		FirstStart:       pick("NAS_FIRST_START_STATUS", "/var/lib/nas-first-start/status.json"),
		ManagedSpec:      pick("NAS_V2_SPEC", inputrule.DefaultAuthority),
		ManagedSchema:    pick("NAS_V2_SCHEMA", "/etc/nas-control/managed-services-v3.schema.json"),
		Platform:         pick("NAS_V2_PLATFORM", "/run/nas-control/platform-capabilities.json"),
		PlatformFallback: "/etc/nas-control/platform-capabilities.json",
		Effective:        pick("NAS_V2_EFFECTIVE", "/run/nas-control/effective.json"),
		OperationGroup:   pick("NAS_OPERATION_GROUP", "nas-operations"),
		CompilerPath:     pick("NAS_V2_GO_BIN", "/run/current-system/sw/bin/nas-v2"),
		InheritedToken:   token != "",
		AlertsOff:        alerting == "0",
		Database:         pick(backupstatus.DatabaseEnv, ""),
		DatabaseCopy:     backupstatus.DatabaseCopyPath,
		State:            state,
	}, nil
}

// Doctor runs the checks. The compiler and lock probes are replaceable so the
// checks can be exercised without a host.
type Doctor struct {
	cfg            Config
	run            func(argv []string, timeout time.Duration) (nascommon.CommandResult, error)
	operationState func() (oplock.State, error)
	operationRoot  func() string
	backup         func() backupstatus.Status
	freePercent    func(path string) (uint64, error)
	zones          func(path string) (storageplanrule.Zones, error)
	now            func() time.Time
}

// New builds a Doctor that runs the real compiler and reads the real lock.
func New(cfg Config) *Doctor {
	return &Doctor{
		cfg:            cfg,
		run:            runBounded,
		operationState: oplock.OperationState,
		operationRoot:  func() string { return oplock.OperationRoot },
		backup:         backupstatus.StatusFromEnvironment,
		freePercent:    freePercent,
		zones:          deviceZones,
		now:            time.Now,
	}
}

// runBounded runs a command without input. The answer of the compiler can be
// larger than the default bound.
func runBounded(argv []string, timeout time.Duration) (nascommon.CommandResult, error) {
	return nascommon.RunCommand(argv, nascommon.RunOptions{Timeout: timeout, HasInput: true, ShowErrors: true, MaxOutputBytes: 16 << 20})
}

func (d *Doctor) versionCheck() Check {
	raw, err := os.ReadFile(d.cfg.VersionFile)
	if err != nil {
		return check("release.version", Critical, "Release version is unavailable").detail(err.Error())
	}
	version := strings.TrimSpace(string(raw))
	if !inputrule.Version(version) {
		return check("release.version", Critical, "Release version is invalid").detail(version)
	}
	return check("release.version", OK, "Running source version "+version)
}

// Summary counts checks by outcome.
type Summary struct {
	OK       int `json:"ok"`
	Warning  int `json:"warning"`
	Critical int `json:"critical"`
	Info     int `json:"info"`
}

// Report is the complete diagnostic report.
type Report struct {
	SchemaVersion  int             `json:"schemaVersion"`
	GeneratedAt    int64           `json:"generatedAt"`
	Status         string          `json:"status"`
	RegistryDigest *string         `json:"registryDigest"`
	Pool           *PoolRecord     `json:"pool"`
	Summary        Summary         `json:"summary"`
	Areas          []Area          `json:"areas"`
	Checks         []Check         `json:"checks"`
	Operations     json.RawMessage `json:"operations"`
}

var severity = map[Status]int{OK: 0, Info: 0, Warning: 1, Critical: 2, Indeterminate: 1}

// Build runs every check.
func (d *Doctor) Build(deep bool) Report {
	var checks []Check
	add := func(area string, items ...Check) {
		for _, item := range items {
			checks = append(checks, item.in(area))
		}
	}
	seen := d.observeUnits()
	backup := d.backup()
	add("configuration", d.versionCheck())
	add("configuration", d.setupChecks()...)
	add("configuration", d.managedServicesCheck())
	add("secrets", d.secretsChecks(seen)...)
	add("storage", d.storageChecks()...)
	pool, layout := d.poolRecord()
	add("storage", layout...)
	add("storage", d.recordChecks()...)
	applications, access := d.applicationChecks()
	checks = append(checks, d.unitChecks(seen)...)
	add("services", d.unitCheck(), applications)
	add("services", d.cloudSyncChecks()...)
	if d.cfg.AlertsOff {
		add("services", check("services.alerts", Warning, "Alerts are off, so a failure shows only here and in Cockpit").
			remediation("Set nas.alerting.enable = true and run nas-rebuild switch"))
	}
	add("identity", d.identitySyncCheck(seen), access)
	add("backup", d.backupCheck(backup))
	add("recovery", recoveryCheck(backuprule.Evidence(backup.Evidence.RestoreVerified)), d.updateCheck())
	add("recovery", d.operationHygieneChecks(deep)...)
	authority, digest := d.authorityChecks()
	add("configuration", authority...)

	var operations any
	state, err := d.operationState()
	if err != nil {
		operations = map[string]any{"busyClasses": []string{}, "active": []string{}, "error": err.Error()}
		add("recovery", check("operations.coordinator", Warning, "Operation coordinator is unreadable").detail(err.Error()))
	} else {
		operations = state.AsJSON()
		if len(state.BusyClasses) > 0 {
			add("recovery", check("operations.coordinator", Info, "Privileged operation is active").detail(strings.Join(state.BusyClasses, ", ")))
		} else {
			add("recovery", check("operations.coordinator", OK, "No conflicting privileged operation is active"))
		}
	}
	encodedOperations, _ := json.Marshal(operations)

	level := 0
	var summary Summary
	for _, item := range checks {
		rank, known := severity[item.Status]
		if !known {
			rank = 2
		}
		level = max(level, rank)
		switch item.Status {
		case OK:
			summary.OK++
		case Warning, Indeterminate:
			summary.Warning++
		case Critical:
			summary.Critical++
		case Info:
			summary.Info++
		}
	}
	report := Report{
		SchemaVersion: 1, GeneratedAt: d.now().Unix(), Pool: pool, Status: []string{"healthy", "degraded", "critical"}[level],
		Summary: summary, Areas: summarizeAreas(checks), Checks: checks, Operations: encodedOperations,
	}
	if digest != nil {
		text := digest.String()
		report.RegistryDigest = &text
	}
	return report
}
