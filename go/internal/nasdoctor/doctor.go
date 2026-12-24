// Package nasdoctor produces the machine-readable appliance authority, drift
// and recovery report behind nas-doctor.
package nasdoctor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/cloudsync"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nasstate"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/osupdate"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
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
	Pool             string
	Dataset          string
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
	State            nasstate.Config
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
	return Config{
		VersionFile:      pick("NAS_VERSION_FILE", "VERSION"),
		SetupState:       pick("NAS_SETUP_STATE", "/var/lib/nas-setup/state.json"),
		Update:           osupdate.DefaultPaths(),
		Ready:            pick("NAS_SECRETS_READY", "/run/nas-secrets/ready"),
		TokenWarning:     pick("NAS_AUTHENTIK_TOKEN_WARNING", "/run/nas-secrets/authentik-token-warning"),
		Pool:             pick("NAS_ZFS_POOL", ""),
		Dataset:          pick("NAS_ZFS_DATASET", ""),
		CloudSync:        pick(cloudsync.PolicyEnv, cloudsync.DefaultPolicyPath),
		SetupJournal:     pick("NAS_SETUP_JOURNAL", "/var/lib/nas-setup/first-run-journal.json"),
		FirstStart:       pick("NAS_FIRST_START_STATUS", "/var/lib/nas-first-start/status.json"),
		ManagedSpec:      pick("NAS_V2_SPEC", v2request.DefaultAuthority),
		ManagedSchema:    pick("NAS_V2_SCHEMA", "/etc/nas-control/managed-services-v3.schema.json"),
		Platform:         pick("NAS_V2_PLATFORM", "/run/nas-control/platform-capabilities.json"),
		PlatformFallback: "/etc/nas-control/platform-capabilities.json",
		Effective:        pick("NAS_V2_EFFECTIVE", "/run/nas-control/effective.json"),
		OperationGroup:   pick("NAS_OPERATION_GROUP", "nas-operations"),
		CompilerPath:     pick("NAS_V2_GO_BIN", "/run/current-system/sw/bin/nas-v2"),
		InheritedToken:   token != "",
		State:            state,
	}, nil
}

// Doctor runs the checks. The compiler and lock probes are replaceable so the
// checks can be exercised without a host.
type Doctor struct {
	cfg            Config
	run            func(argv []string, input string, timeout time.Duration) (nascommon.CommandResult, error)
	operationState func() (oplock.State, error)
	operationRoot  func() string
	backup         func() backupstatus.Status
	freePercent    func(path string) (uint64, error)
	now            func() time.Time
}

// New builds a Doctor that runs the real compiler and reads the real lock.
func New(cfg Config) *Doctor {
	return &Doctor{
		cfg:            cfg,
		run:            runWithInput,
		operationState: oplock.OperationState,
		operationRoot:  func() string { return oplock.OperationRoot },
		backup:         backupstatus.StatusFromEnvironment,
		freePercent:    freePercent,
		now:            time.Now,
	}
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

// setupFile holds the only fields of the setup files the doctor interprets;
// other fields belong to the components that write them.
type setupFile struct {
	Status     string  `json:"status"`
	PlanDigest *string `json:"planDigest"`
	Error      *string `json:"error"`
}

// readSetupFile decodes an optional JSON object; a missing file is nil.
func readSetupFile(path string) (*setupFile, error) {
	// #nosec G304 -- reads the configured appliance setup status file.
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var value setupFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&value); err != nil || decoder.More() {
		return nil, fmt.Errorf("%s: not a JSON object with typed status fields", path)
	}
	return &value, nil
}

func (d *Doctor) setupChecks() []Check {
	unreadable := func(err error) []Check {
		return []Check{check("setup.state", Critical, "Setup state is unreadable").detail(err.Error()).
			remediation("Inspect and restore the setup journal/state from a trusted backup")}
	}
	state, err := readSetupFile(d.cfg.SetupState)
	if err != nil {
		return unreadable(err)
	}
	journal, err := readSetupFile(d.cfg.SetupJournal)
	if err != nil {
		return unreadable(err)
	}
	first, err := readSetupFile(d.cfg.FirstStart)
	if err != nil {
		return unreadable(err)
	}
	var checks []Check
	journalStatus := ""
	if journal != nil {
		journalStatus = journal.Status
		failure := "unknown failure"
		if journal.Error != nil && *journal.Error != "" {
			failure = *journal.Error
		}
		switch journalStatus {
		case "manual-recovery-required":
			detail := "journal stopped at a non-compensatable boundary"
			if journal.Error != nil && *journal.Error != "" {
				detail = *journal.Error
			}
			checks = append(checks, check("setup.journal", Critical, "First-start requires manual recovery").detail(detail).
				remediation("Use sudo nas-setup status and sudo nas-setup reconcile-first-run before retrying"))
		case "failed":
			checks = append(checks, check("setup.journal", Warning, "First-start journal records a failed attempt").detail(failure))
		case "pending", "running", "resuming", "cancelled":
			checks = append(checks, check("setup.journal", Info, "First-start journal is "+journalStatus))
		case "reconciled":
			checks = append(checks, check("setup.journal", Info, "The recovery of the first start was acknowledged; the setup can run again"))
		case "complete":
			checks = append(checks, check("setup.journal", OK, "First-start journal is committed"))
		default:
			checks = append(checks, check("setup.journal", Warning, "First-start journal has an unknown status").detail(journalStatus))
		}
	}
	stateStatus := ""
	switch {
	case state != nil:
		stateStatus = state.Status
		switch {
		case stateStatus == "complete":
			switch {
			case state.PlanDigest == nil || !setuprule.ValidDigest(*state.PlanDigest):
				checks = append(checks, check("setup.state", Critical, "Completed setup state has no valid plan digest"))
			default:
				checks = append(checks, check("setup.state", OK, "Setup state is complete and bound to a plan digest"))
			}
		default:
			checks = append(checks, check("setup.state", Critical, "Setup state has an invalid completion status").detail(stateStatus))
		}
	default:
		status := ""
		if first != nil {
			status = first.Status
		}
		switch status {
		case "ready", "configuration-missing", "configuration-invalid":
			checks = append(checks, check("setup.state", Info, fmt.Sprintf("Initial setup is not complete (%s)", status)))
		case "manual-recovery-required", "journal-invalid", "journal-unreadable", "state-invalid":
			checks = append(checks, check("setup.state", Warning, fmt.Sprintf("Initial setup needs attention (%s)", status)).
				remediation("Run sudo nas-setup status"))
		default:
			checks = append(checks, check("setup.state", Warning, "Setup state is absent and first-start readiness is unknown"))
		}
	}
	if stateStatus == "complete" && journalStatus != "complete" {
		checks = append(checks, check("setup.commit-consistency", Critical, "Durable setup state and journal commit disagree").
			detail(fmt.Sprintf("state=%s, journal=%s", stateStatus, journalStatus)))
	}
	return checks
}

func (d *Doctor) platformPath() string {
	if info, err := os.Stat(d.cfg.Platform); err == nil && info != nil {
		return d.cfg.Platform
	}
	return d.cfg.PlatformFallback
}

// diagnosticError is an expected compiler or host-inventory failure.
type diagnosticError struct{ message string }

func (e *diagnosticError) Error() string { return e.message }

// compileManaged runs the V2 compiler over the desired state and returns the
// effective document it reports.
func (d *Doctor) compileManaged() (json.RawMessage, error) {
	args := []string{d.cfg.CompilerPath, "compile-snapshot", "--schema", d.cfg.ManagedSchema}
	if info, err := os.Stat(d.platformPath()); err == nil && info.Mode().IsRegular() {
		args = append(args, "--platform", d.platformPath())
	} else {
		args = append(args, "--no-platform")
	}
	if _, err := os.Stat(d.cfg.ManagedSpec); err != nil {
		return nil, err
	}
	result, err := d.run(append(args, "--spec", d.cfg.ManagedSpec), "", 30*time.Second)
	if err != nil {
		return nil, err
	}
	if result.ReturnCode == 124 {
		return nil, &diagnosticError{"Managed Services V2 compiler timed out"}
	}
	if result.ReturnCode != 0 {
		message := strings.TrimSpace(result.Stderr)
		var failure struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(message), &failure) == nil && failure.Error.Message != "" {
			message = failure.Error.Message
		}
		if message == "" {
			message = "Managed Services V2 compiler failed"
		}
		return nil, &diagnosticError{message}
	}
	var report struct {
		Effective json.RawMessage `json:"effective"`
	}
	if err := json.Unmarshal([]byte(result.Stdout), &report); err != nil || len(report.Effective) == 0 || string(report.Effective) == "null" {
		return nil, &diagnosticError{"Managed Services V2 compiler returned an invalid report"}
	}
	return report.Effective, nil
}

// effectiveView is the part of an effective document the doctor reports.
type effectiveView struct {
	Generation json.RawMessage            `json:"generation"`
	Services   map[string]json.RawMessage `json:"services"`
}

func decodeEffective(raw []byte) (effectiveView, any, error) {
	var view effectiveView
	if err := json.Unmarshal(raw, &view); err != nil {
		return effectiveView{}, nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var whole any
	if err := decoder.Decode(&whole); err != nil {
		return effectiveView{}, nil, err
	}
	if _, isObject := whole.(map[string]any); !isObject {
		return effectiveView{}, nil, errors.New("top-level value is not an object")
	}
	return view, whole, nil
}

func generationText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "None"
	}
	return string(raw)
}

func (d *Doctor) managedServicesCheck() Check {
	const id = "runtime.managed-services"
	expectedRaw, err := d.compileManaged()
	var diagnostic *diagnosticError
	switch {
	case errors.Is(err, fs.ErrNotExist) && d.lifecycle() != unlocked:
		return check(id, Info, "The desired state of the applications is readable while the NAS is unlocked").observed(MissingObservation)
	case errors.As(err, &diagnostic):
		return check(id, Critical, "Managed Services V2 desired state is invalid for this host").detail(err.Error()).
			remediation("Repair the application file shown by nas-managed-services-control document, then reconcile")
	case err != nil:
		return check(id, Critical, "Managed Services V2 authority or installed validation metadata is unreadable").detail(err.Error())
	}
	expected, expectedWhole, err := decodeEffective(expectedRaw)
	if err != nil {
		return check(id, Critical, "Managed Services V2 desired state is invalid for this host").
			detail("Managed Services V2 compiler returned an invalid report")
	}
	raw, err := os.ReadFile(d.cfg.Effective)
	if errors.Is(err, fs.ErrNotExist) {
		return check(id, Warning, "Managed Services V2 effective state is absent").detail(d.cfg.Effective).
			remediation("Run nas-managed-services-control reconcile")
	}
	var effective effectiveView
	var effectiveWhole any
	if err == nil {
		effective, effectiveWhole, err = decodeEffective(raw)
	}
	if err != nil {
		return check(id, Critical, "Managed Services V2 effective state is unreadable").
			detail(fmt.Sprintf("%s: %v", d.cfg.Effective, err)).
			remediation("Run nas-managed-services-control reconcile after repairing the runtime state")
	}
	if !reflect.DeepEqual(effectiveWhole, expectedWhole) {
		return check(id, Critical, "Managed Services V2 effective state does not match the desired state and current host inventory").
			detail(fmt.Sprintf("desiredGeneration=%s, effectiveGeneration=%s", generationText(expected.Generation), generationText(effective.Generation))).
			remediation("Run nas-managed-services-control reconcile; if drift remains, inspect the finite compiler/reconciler")
	}
	return check(id, OK, fmt.Sprintf("Managed Services V2 authority is valid and reconciled (%d services)", len(expected.Services))).
		detail(d.cfg.ManagedSpec)
}

func (d *Doctor) operationHygieneChecks(deep bool) []Check {
	var checks []Check
	if d.cfg.InheritedToken {
		checks = append(checks, check("operations.inherited-token", Warning, "An operation coordination token is present in this diagnostic environment").
			remediation("Run nas-doctor from a clean administrator shell unless it is intentionally nested inside an active NAS operation"))
	}
	if !deep {
		return checks
	}
	root := d.operationRoot()
	info, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return append(checks, check("operations.root-policy", Warning, "Operation coordinator runtime directory is absent").detail(root).
			remediation("Verify systemd-tmpfiles created the nas-operations runtime directory before privileged administration"))
	}
	if err != nil {
		return append(checks, check("operations.root-policy", Warning, "Operation coordinator runtime directory cannot be inspected").detail(err.Error()))
	}
	group, err := user.LookupGroup(d.cfg.OperationGroup)
	if err != nil {
		return append(checks, check("operations.root-policy", Critical, "Dedicated NAS operation group is missing").detail(d.cfg.OperationGroup))
	}
	var uid, gid uint32
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		uid, gid = stat.Uid, stat.Gid
	}
	mode := info.Mode().Perm()
	if info.Mode()&fs.ModeSetgid != 0 {
		mode |= 0o2000
	}
	if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 || uid != 0 || fmt.Sprint(gid) != group.Gid || mode != 0o2770 {
		return append(checks, check("operations.root-policy", Critical, "Operation coordinator runtime directory ownership or mode is unsafe").
			detail(fmt.Sprintf("path=%s, uid=%d, gid=%d, mode=%04o; expected uid=0, gid=%s, mode=2770", root, uid, gid, mode, group.Gid)).
			remediation("Restore the systemd-tmpfiles policy and recreate the runtime directory before privileged mutations"))
	}
	return append(checks, check("operations.root-policy", OK, "Operation coordinator runtime directory has the expected owner/group/mode"))
}

func (d *Doctor) authorityChecks() ([]Check, *nasstate.Digest) {
	registry, err := d.cfg.State.Authorities()
	var digest nasstate.Digest
	if err == nil {
		digest, err = nasstate.RegistryDigest(registry)
	}
	if err != nil {
		return []Check{check("state.registry", Critical, "State authority registry is invalid").detail(err.Error())}, nil
	}
	checks := []Check{check("state.registry", OK, fmt.Sprintf("State authority registry contains %d entries", len(registry))).detail(digest.String())}
	for _, authority := range registry {
		id := "state.authority." + authority.Name().String()
		info, err := os.Lstat(authority.Source())
		switch {
		case errors.Is(err, fs.ErrNotExist) && authority.Optional():
			checks = append(checks, check(id, OK, "Optional authority is absent").detail(authority.Source()))
			continue
		case errors.Is(err, fs.ErrNotExist) && d.lifecycle() != unlocked:
			checks = append(checks, check(id, Info, "State authority is readable while the NAS is unlocked").detail(authority.Source()).observed(MissingObservation))
			continue
		case errors.Is(err, fs.ErrNotExist):
			checks = append(checks, check(id, Critical, "Required state authority is absent").detail(authority.Source()))
			continue
		case err != nil:
			checks = append(checks, check(id, Critical, "State authority is unreadable").detail(err.Error()))
			continue
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			checks = append(checks, check(id, Critical, "State authority contains an unsafe object").detail("authority root is a symlink: "+authority.Source()))
			continue
		}
		if err := nasstate.EnsureSafeTree(authority.Source()); err != nil {
			checks = append(checks, check(id, Critical, "State authority contains an unsafe object").detail(err.Error()))
			continue
		}
		checks = append(checks, check(id, OK, "State authority is present and structurally safe").detail(authority.Source()))
	}
	return checks, &digest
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
	applications, access := d.applicationChecks()
	checks = append(checks, d.unitChecks(seen)...)
	add("services", d.unitCheck(), applications)
	add("services", d.cloudSyncChecks()...)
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
		SchemaVersion: 1, GeneratedAt: d.now().Unix(), Status: []string{"healthy", "degraded", "critical"}[level],
		Summary: summary, Areas: summarizeAreas(checks), Checks: checks, Operations: encodedOperations,
	}
	if digest != nil {
		text := digest.String()
		report.RegistryDigest = &text
	}
	return report
}

// Human renders the report for a terminal.
func Human(report Report) string {
	lines := []string{
		"NAS doctor: " + report.Status,
		fmt.Sprintf("Checks: %d ok, %d warning, %d critical, %d info", report.Summary.OK, report.Summary.Warning, report.Summary.Critical, report.Summary.Info),
	}
	for _, area := range report.Areas {
		line := fmt.Sprintf("%-14s %s", area.Label, area.State)
		if area.State != "ok" {
			line += ": " + area.Summary
		}
		lines = append(lines, line)
	}
	for _, item := range report.Checks {
		line := fmt.Sprintf("[%-13s] %s: %s", strings.ToUpper(string(item.Status)), item.ID, item.Summary)
		if item.Detail != nil && *item.Detail != "" {
			line += " — " + *item.Detail
		}
		lines = append(lines, line)
		if item.Remediation != nil && *item.Remediation != "" {
			lines = append(lines, "  Next: "+*item.Remediation)
		}
	}
	return strings.Join(lines, "\n")
}

// ExitCode maps the report status to the process exit code.
func ExitCode(report Report) int {
	switch report.Status {
	case "healthy":
		return 0
	case "degraded":
		return 1
	}
	return 2
}

const usageText = "usage: nas-doctor [-h] [--json] [--deep]\n"

// Run is the nas-doctor command line.
func Run(args []string, getenv Getenv, stdout, stderr io.Writer) int {
	var jsonOutput, deep bool
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			fmt.Fprint(stdout, usageText+"\nProduce one machine-readable appliance authority, drift, and recovery report.\n\noptions:\n  -h, --help  show this help message and exit\n  --json      Emit the complete JSON report\n  --deep      Include deeper privileged state and consistency checks\n")
			return 0
		case "--json":
			jsonOutput = true
		case "--deep":
			deep = true
		default:
			fmt.Fprintf(stderr, "%snas-doctor: error: unrecognized arguments: %s\n", usageText, arg)
			return 2
		}
	}
	cfg, err := ConfigFromEnv(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "nas-doctor: %v\n", err)
		return 1
	}
	report := New(cfg).Build(deep)
	if jsonOutput {
		encoded, err := nascommon.MarshalIndentJSON(report)
		if err != nil {
			fmt.Fprintf(stderr, "nas-doctor: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(encoded)
	} else {
		fmt.Fprintln(stdout, Human(report))
	}
	return ExitCode(report)
}
