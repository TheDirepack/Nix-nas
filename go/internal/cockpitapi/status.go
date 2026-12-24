package cockpitapi

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// ServiceState is one systemd unit's observed state.
type ServiceState struct {
	LoadState     string  `json:"loadState"`
	ActiveState   string  `json:"activeState"`
	SubState      string  `json:"subState"`
	UnitFileState string  `json:"unitFileState"`
	Result        string  `json:"result"`
	MemoryBytes   *uint64 `json:"memoryBytes"`
}

func (a *App) serviceStates(units []syspath.Unit) (map[string]ServiceState, error) {
	output := map[string]ServiceState{}
	if len(units) == 0 {
		return output, nil
	}
	argv := []string{"systemctl", "show", "--property=Id,LoadState,ActiveState,SubState,UnitFileState,MemoryCurrent,Result"}
	for _, unit := range units {
		argv = append(argv, unit.String())
	}
	result, err := a.run(argv, nascommon.RunOptions{Timeout: seconds(30)})
	if err != nil {
		return nil, err
	}
	if result.ReturnCode != 0 {
		return nil, fmt.Errorf("systemctl show failed: %s", strings.TrimSpace(result.Stderr))
	}
	for unit, row := range nascommon.ParseSystemdShow(result.Stdout) {
		var memory *uint64
		if raw := row["MemoryCurrent"]; raw != "[not set]" {
			if value, err := strconv.ParseUint(raw, 10, 64); err == nil {
				memory = &value
			}
		}
		output[unit] = ServiceState{
			LoadState: valueOr(row, "LoadState"), ActiveState: valueOr(row, "ActiveState"), SubState: valueOr(row, "SubState"),
			UnitFileState: valueOr(row, "UnitFileState"), Result: valueOr(row, "Result"), MemoryBytes: memory,
		}
	}
	return output, nil
}

func valueOr(row map[string]string, key string) string {
	if value, ok := row[key]; ok {
		return value
	}
	return "unknown"
}

func (a *App) managedServicesStatus() ManagedStatus {
	argv := []string{"nas-managed-services-control", "status"}
	result, err := a.run(argv, nascommon.RunOptions{Timeout: seconds(120)})
	if err != nil {
		return failedManaged("Managed Services V2 status is unavailable: " + err.Error())
	}
	if result.ReturnCode != 0 {
		return failedManaged(a.operationError(argv, result).Error())
	}
	status, err := parseManagedStatus(result.Stdout)
	if err != nil {
		return failedManaged(err.Error())
	}
	return status
}

// portalEntries returns the links of the V2 portal projection. The projection
// and the page both refuse unsafe addresses.
func (a *App) portalEntries() []json.RawMessage {
	entries := []json.RawMessage{}
	data, err := os.ReadFile(a.Cfg.PortalModel)
	if err != nil {
		return entries
	}
	var model struct {
		SchemaVersion int               `json:"schemaVersion"`
		Source        string            `json:"source"`
		Entries       []json.RawMessage `json:"entries"`
	}
	if json.Unmarshal(data, &model) != nil || model.SchemaVersion != 2 || model.Source != "managed-services-v2" {
		return entries
	}
	for _, raw := range model.Entries {
		if isJSONObject(raw) {
			entries = append(entries, raw)
		}
	}
	return entries
}

func (a *App) staticLinks() map[string]string {
	links := map[string]string{
		"identity":        a.Cfg.IdentityURL,
		"scheduler":       "/cockpit/system/services#/?type=timer",
		"containers":      "/cockpit/podman",
		"storage":         "/cockpit/storage",
		"network":         "/cockpit/network",
		"power":           "/cockpit/system",
		"logs":            "/cockpit/system/logs",
		"terminal":        "/cockpit/system/terminal",
		"docs":            "/cockpit/cockpit/@localhost/nas/docs/index.html",
		"accountSettings": "/settings/",
	}
	if _, err := os.Stat(a.Cfg.MachinesPage); err == nil {
		links["virtualMachines"] = "/cockpit/@localhost/machines"
	}
	return links
}

func (a *App) setupStatus() (json.RawMessage, error) {
	return a.commandDocument([]string{a.setupEntry(), "status"}, true, seconds(30), nil)
}

func (a *App) updateStatus() (UpdateStatus, error) {
	raw, err := a.commandDocument([]string{"nas-update", "--status", "--json"}, true, seconds(30), nil)
	if err != nil {
		return UpdateStatus{}, err
	}
	if data, rerr := os.ReadFile(a.Cfg.UpdateManualRecovery); rerr == nil && isJSONObject(data) {
		if merged, merr := withFields(raw, field{"manualRecovery", json.RawMessage(data)}); merr == nil {
			raw = merged
		}
	}
	return parseUpdateStatus(raw), nil
}

// healthStatus passes on the areas of nas-doctor, which derives them. Its exit
// status repeats the severity of the report.
func (a *App) healthStatus() (json.RawMessage, error) {
	argv := []string{"nas-doctor", "--json"}
	result, err := a.run(argv, nascommon.RunOptions{Timeout: seconds(30)})
	if err != nil {
		return nil, err
	}
	var report struct {
		Areas []struct {
			ID      string `json:"id"`
			Label   string `json:"label"`
			State   string `json:"state"`
			Summary string `json:"summary"`
		} `json:"areas"`
	}
	if result.ReturnCode < 0 || result.ReturnCode > 2 || json.Unmarshal([]byte(result.Stdout), &report) != nil || len(report.Areas) == 0 {
		return nil, a.operationError(argv, result)
	}
	return mustMarshal(report), nil
}

type activeView struct {
	Action     any      `json:"action"`
	Classes    []string `json:"classes"`
	PID        any      `json:"pid"`
	Diagnostic string   `json:"diagnostic,omitempty"`
}

// OperationsView is the advisory lock snapshot with per-action conflicts.
type OperationsView struct {
	BusyClasses              []string            `json:"busyClasses"`
	Active                   []activeView        `json:"active"`
	Reservations             []string            `json:"reservations"`
	SnapshotSemantics        string              `json:"snapshotSemantics"`
	Error                    string              `json:"error,omitempty"`
	ConflictsByAction        map[string][]string `json:"conflictsByAction"`
	ManagedServicesConflicts []string            `json:"managedServicesConflicts"`
}

// operationState combines the lock snapshot with the given managed status.
func (a *App) operationState(managed ManagedStatus) OperationsView {
	view := OperationsView{
		BusyClasses: []string{}, Active: []activeView{}, Reservations: []string{},
		SnapshotSemantics: "advisory-single-kernel-flock",
	}
	state, err := a.OperationState()
	if err != nil {
		view.Error = err.Error()
	} else {
		view.BusyClasses = append(view.BusyClasses, state.BusyClasses...)
		for _, info := range state.Active {
			view.Active = append(view.Active, activeView{info.Action, append([]string{}, info.Classes...), info.PID, info.Diagnostic})
		}
	}
	view.ConflictsByAction = map[string][]string{"protected-restart": append([]string{}, protectedRestartConflicts...)}
	for _, job := range managed.jobs {
		view.ConflictsByAction[job.ID.String()] = []string{"runtime"}
	}
	view.ManagedServicesConflicts = []string{}
	for _, class := range []string{"appliance", "first-start", "runtime"} {
		for _, busy := range view.BusyClasses {
			if busy == class {
				view.ManagedServicesConflicts = append(view.ManagedServicesConflicts, class)
			}
		}
	}
	return view
}

func (a *App) firstStartStatus() (PreparedStart, error) {
	raw, err := a.commandDocument([]string{a.setupEntry(), "prepare-first-start", "--config", a.Cfg.FirstRunConfig}, true, seconds(60), nil)
	if err != nil {
		return PreparedStart{}, err
	}
	return parsePreparedStart(raw)
}

// errJobMalformed is a report that no worker of this version wrote.
var errJobMalformed = &APIError{Message: "First-start job status is invalid"}

func (a *App) firstStartJobStatus(id JobID) (JobStatus, error) {
	data, err := readJobStatusFile(a.Cfg.JobsDir, id)
	if os.IsNotExist(err) {
		return JobStatus{raw: mustMarshal(map[string]any{"schemaVersion": 1, "jobId": id.String(), "status": "pending"}), ID: id, Status: "pending"}, nil
	}
	if err != nil {
		return JobStatus{}, fmt.Errorf("Unable to read first-start job status: %w", err)
	}
	if !json.Valid(data) {
		return JobStatus{}, errJobMalformed
	}
	var wire struct {
		JobID  string `json:"jobId"`
		Status string `json:"status"`
	}
	if !isJSONObject(data) || json.Unmarshal(data, &wire) != nil || wire.JobID != id.String() {
		return JobStatus{}, errJobMalformed
	}
	return JobStatus{raw: json.RawMessage(strings.TrimSpace(string(data))), ID: id, Status: wire.Status}, nil
}

func readJobStatusFile(dir string, id JobID) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(id.String() + ".json")
}

func readOptionalText(path string) *string {
	// #nosec G304 -- caller selects the configured runtime status marker.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return nil
	}
	return &text
}

// ZFSReport is the pool and dataset health summary.
type ZFSReport struct {
	Healthy    *bool  `json:"healthy"`
	StateLabel string `json:"stateLabel"`
	CheckedAt  string `json:"checkedAt"`
	Summary    string `json:"summary"`
	Dataset    string `json:"dataset"`
}

// FailedUnitsStatus says whether the failed-unit list is trustworthy.
type FailedUnitsStatus struct {
	State     string `json:"state"`
	CheckedAt string `json:"checkedAt"`
}

// Overview is the Cockpit landing-page document.
type Overview struct {
	Host                  string            `json:"host"`
	ProtectedReady        bool              `json:"protectedReady"`
	AuthentikTokenWarning *string           `json:"authentikTokenWarning"`
	Health                json.RawMessage   `json:"health"`
	Setup                 json.RawMessage   `json:"setup"`
	ManagedServices       ManagedStatus     `json:"managedServices"`
	Update                json.RawMessage   `json:"update"`
	Backup                json.RawMessage   `json:"backup"`
	Operations            OperationsView    `json:"operations"`
	Services              json.RawMessage   `json:"services"`
	ZFS                   ZFSReport         `json:"zfs"`
	FailedUnits           *[]string         `json:"failedUnits"`
	FailedUnitsStatus     FailedUnitsStatus `json:"failedUnitsStatus"`
	Links                 map[string]string `json:"links"`
	ManagedServiceLinks   []json.RawMessage `json:"managedServiceLinks"`
}

type probeOutcome struct {
	value any
	err   error
}

func (a *App) probeFailure(name string, err error) json.RawMessage {
	reference := tokenHex(6)
	a.diagnostic(fmt.Sprintf("nas-cockpit-api overview reference=%s probe=%s error=%q", reference, name, err.Error()))
	return mustMarshal(map[string]any{"ok": false, "error": "Probe failed (reference " + reference + ")"})
}

// collect runs fn on its own goroutine, bounded by the probe timeout.
func (a *App) collect(fn func() (any, error)) (any, error) {
	channel := make(chan probeOutcome, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				channel <- probeOutcome{err: fmt.Errorf("probe panicked: %v", r)}
			}
		}()
		value, err := fn()
		channel <- probeOutcome{value, err}
	}()
	select {
	case outcome := <-channel:
		return outcome.value, outcome.err
	case <-time.After(a.ProbeTimeout):
		return nil, fmt.Errorf("probe timed out")
	}
}

// overview aggregates the landing-page state. Probes are independent and run
// concurrently; a failing probe contributes an error row, never an error.
func (a *App) overview() (Overview, error) {
	units := []syspath.Unit{
		syspath.MustUnit("nas-protected-services.target"),
		syspath.MustUnit("postgresql.service"),
		syspath.MustUnit("authentik.service"),
		syspath.MustUnit("authentik-worker.service"),
		syspath.MustUnit("cockpit.socket"),
		syspath.MustUnit("caddy.service"),
		syspath.MustUnit("sanoid.service"),
		syspath.MustUnit("grafana.service"),
		syspath.MustUnit("victoriametrics.service"),
		syspath.MustUnit("alertmanager.service"),
		syspath.MustUnit("ntfy-sh.service"),
	}
	units = slices.AppendSeq(units, maps.Values(hostJobs))
	command := func(argv ...string) func() (any, error) {
		return func() (any, error) { return a.run(argv, nascommon.RunOptions{Timeout: seconds(20)}) }
	}
	pool, dataset := a.Cfg.ZFSPool, a.Cfg.ZFSDataset
	type entry struct {
		name string
		fn   func() (any, error)
	}
	probes := []entry{
		{"health", func() (any, error) { return a.healthStatus() }},
		{"setup", func() (any, error) { return a.setupStatus() }},
		{"update", func() (any, error) { return a.updateStatus() }},
		{"backup", func() (any, error) { return a.BackupStatus() }},
		{"managed", func() (any, error) { return a.managedServicesStatus(), nil }},
		{"services", func() (any, error) { return a.serviceStates(units) }},
		{"zpool", command("zpool", "status", "-x", pool)},
		{"zfs", command("zfs", "list", "-H", "-o", "name,used,avail,refer,mountpoint", dataset)},
		{"failed", command("systemctl", "--failed", "--no-legend", "--plain")},
	}
	type result struct {
		value any
		err   error
	}
	results := make(map[string]result, len(probes))
	channels := make([]chan result, len(probes))
	for i, probe := range probes {
		channels[i] = make(chan result, 1)
		go func() {
			value, err := a.collect(probe.fn)
			channels[i] <- result{value, err}
		}()
	}
	for i, probe := range probes {
		results[probe.name] = <-channels[i]
	}
	raw := func(name string) json.RawMessage {
		r := results[name]
		if r.err != nil {
			return a.probeFailure(name, r.err)
		}
		switch value := r.value.(type) {
		case json.RawMessage:
			return value
		case UpdateStatus:
			return value.raw
		default:
			return mustMarshal(value)
		}
	}
	command2 := func(name string) (nascommon.CommandResult, bool) {
		r := results[name]
		if r.err != nil {
			a.probeFailure(name, r.err)
			return nascommon.CommandResult{}, false
		}
		value, ok := r.value.(nascommon.CommandResult)
		return value, ok
	}
	managed, ok := results["managed"].value.(ManagedStatus)
	if !ok {
		a.probeFailure("managed", results["managed"].err)
		managed = failedManaged("Managed Services V2 status did not answer in time.")
	}
	zpool, zpoolOK := command2("zpool")
	zfs, zfsOK := command2("zfs")
	failed, failedOK := command2("failed")
	checkedAt := time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")
	poolKnown := zpoolOK && zpool.ReturnCode == 0
	poolText := strings.TrimSpace(zpool.Stdout)
	poolHealthy := poolKnown && (poolText == "all pools are healthy" || poolText == "pool '"+pool+"' is healthy")
	report := ZFSReport{
		StateLabel: "Status unavailable", CheckedAt: checkedAt,
		Summary: commandSummary(zpool, zpoolOK), Dataset: commandSummary(zfs, zfsOK),
	}
	if poolKnown {
		report.Healthy = &poolHealthy
		report.StateLabel = "Attention required"
		if poolHealthy {
			report.StateLabel = "Healthy"
		}
	}
	view := Overview{
		ZFS: report, FailedUnitsStatus: FailedUnitsStatus{"unknown", checkedAt},
		Health: raw("health"), Setup: raw("setup"), Update: raw("update"), Backup: raw("backup"), Services: raw("services"),
		ManagedServices: managed, Operations: a.operationState(managed), Links: a.staticLinks(),
		ManagedServiceLinks: a.portalEntries(),
	}
	if failedOK && failed.ReturnCode == 0 {
		list := []string{}
		for _, line := range strings.Split(strings.TrimSpace(failed.Stdout), "\n") {
			if line != "" {
				list = append(list, strings.TrimRight(line, "\r"))
			}
		}
		view.FailedUnits, view.FailedUnitsStatus.State = &list, "known"
	}
	view.Host, _ = a.Hostname()
	_, readyErr := os.Stat(a.Cfg.ReadyPath)
	view.ProtectedReady = readyErr == nil
	view.AuthentikTokenWarning = readOptionalText(a.Cfg.TokenWarningPath)
	return view, nil
}

func commandSummary(result nascommon.CommandResult, ok bool) string {
	if !ok {
		return "unavailable"
	}
	text := result.Stdout
	if text == "" {
		text = result.Stderr
	}
	return strings.TrimSpace(text)
}
