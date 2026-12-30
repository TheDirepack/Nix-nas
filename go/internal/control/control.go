// Package control answers for the state of the applications and changes it on request.
package control

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/apply"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/authentik"
	"github.com/TheDirepack/Nix-nas/go/internal/caddy"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/generation"
	"github.com/TheDirepack/Nix-nas/go/internal/history"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

type Control struct {
	Options                                compiler.Options
	Effective, Reconciled, Systemctl, unit string
	journalctl                             string
	// ready exists while the machine secrets are active.
	ready string
	// restore brings application data back from a backup.
	restore appbackup.Restore
	appRoot string
	// held has a file for each application that Caddy must not reach.
	held   string
	skopeo string
}

func Installed() Control {
	options := compiler.InstalledOptions()
	options.Platform = cmp.Or(os.Getenv("NAS_V2_PLATFORM"), "/run/nas-control/platform-capabilities.json")
	if info, err := os.Stat(options.Platform); err != nil || !info.Mode().IsRegular() { // #nosec G703 -- the unit names the file, and only its presence is read
		options.Platform = ""
	}
	effective := cmp.Or(os.Getenv("NAS_V2_EFFECTIVE"), "/run/nas-control/effective.json")
	return Control{
		Options: options, Effective: effective,
		Reconciled: cmp.Or(os.Getenv("NAS_V2_SYSTEMD_STATE"), "/run/nas-control/systemd-reconciled.json"),
		Systemctl:  cmp.Or(os.Getenv("NAS_V2_SYSTEMCTL"), "systemctl"),
		journalctl: cmp.Or(os.Getenv("NAS_V2_JOURNALCTL"), "journalctl"),
		ready:      cmp.Or(os.Getenv("NAS_SECRETS_READY"), "/run/nas-secrets/ready"),
		unit:       cmp.Or(os.Getenv("NAS_V2_RECONCILE_UNIT"), "nas-managed-services-reconcile.service"),
		appRoot:    cmp.Or(os.Getenv("NAS_V2_APP_ROOT"), appspec.AppRoot),
		held:       caddy.HeldDirectory,
		skopeo:     os.Getenv("NAS_V2_SKOPEO"),
		restore: appbackup.Restore{
			Applied:      filepath.Join(filepath.Dir(effective), generation.AppliedLink),
			RecoverySet:  cmp.Or(os.Getenv("NAS_V2_RECOVERY_SET"), "/var/lib/nas-backup/staging/recovery-set.json"),
			Record:       cmp.Or(os.Getenv("NAS_V2_DATA_RESTORE"), "/var/lib/nas-backup/data-restore.json"),
			Updates:      cmp.Or(os.Getenv("NAS_V2_UPDATES"), "/var/lib/nas-updates"),
			StorageTools: os.Getenv("NAS_V2_STORAGE_TOOLS"), Podman: os.Getenv("NAS_V2_PODMAN"), Copy: os.Getenv("NAS_V2_CP"),
		},
	}
}

func (control Control) systemd(ctx context.Context, duration time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	cmd := exec.CommandContext(ctx, control.Systemctl, []string(args)...) // #nosec G204 G702 -- installed launcher pins systemctl and uses validated operands
	output, diagnostic, err := nativetool.Capture(cmd, 16<<20)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) && diagnostic != "" {
			return nil, fmt.Errorf("systemctl %s: %.2000s", args[0], strings.TrimSpace(diagnostic))
		}
		return nil, fmt.Errorf("systemctl %s: %w", args[0], err)
	}
	return output, nil
}

func (control Control) reconcileTimeout() time.Duration {
	budget, err := apply.ReadBudget(control.Options.Spec, control.Reconciled)
	if err != nil {
		return 330 * time.Second
	}
	return time.Duration(budget.TransactionSeconds+30) * time.Second
}

func recordUnitState(snapshot map[string]map[string]string, state map[string]string) {
	if id := state["Id"]; id != "" {
		snapshot[id] = state
	}
}

func parseUnitSnapshot(raw []byte) (map[string]map[string]string, error) {
	snapshot := map[string]map[string]string{}
	state := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			recordUnitState(snapshot, state)
			state = map[string]string{}
			continue
		}
		if key, value, ok := strings.Cut(line, "="); ok {
			state[key] = value
		}
	}
	recordUnitState(snapshot, state)
	return snapshot, scanner.Err()
}

// controlStateLabel describes only what runs. The mode, and whether the
// application reached its desired state and works, are separate answers.
func controlStateLabel(states []string, unavailable, running bool, mode, kind string) (string, string) {
	switch {
	case mode == "off" && !slices.ContainsFunc(states, func(s string) bool { return s != "inactive" }):
		return "Stopped", "neutral"
	case unavailable || len(states) == 0 || slices.Contains(states, "unknown"):
		return "Status unavailable", "warning"
	case slices.Contains(states, "failed"):
		return "Failed", "warning"
	case slices.Contains(states, "activating"):
		return "Starting", "warning"
	case slices.Contains(states, "deactivating"):
		return "Stopping", "warning"
	case slices.Contains(states, "reloading"):
		return "Reloading", "warning"
	case slices.ContainsFunc(states, func(s string) bool { return s != "active" && s != "inactive" }):
		return "Status unavailable", "warning"
	case running:
		return "Running", "ok"
	case kind == "job" && slices.Contains(states, "active"):
		return "Scheduled", "ok"
	case mode == "on-demand":
		return "Sleeping", "ok"
	case kind == "job", kind == "session":
		return "Idle", "ok"
	default:
		return "Stopped", "warning"
	}
}

func enrichServiceStatus(row editor.Object, states map[string]map[string]string, at string) error {
	mode := editor.String(row["effectiveMode"], "")
	kind := editor.String(row["workloadKind"], "")
	units, ok := row["units"].([]editor.Object)
	if !ok {
		return fmt.Errorf("status for %v has invalid units", row["id"])
	}
	var phases []string
	var unavailable, running bool
	for _, unit := range units {
		name, ok := unit["unit"].(string)
		if !ok || name == "" {
			return fmt.Errorf("status for %v has an invalid unit name", row["id"])
		}
		state := states[name]
		load, phase, sub := state["LoadState"], state["ActiveState"], state["SubState"]
		if load == "" {
			load = "unknown"
		}
		if phase == "" {
			phase = "unknown"
		}
		if sub == "" {
			sub = "unknown"
		}
		loadFailed := load == "not-found" || load == "error" || load == "bad-setting"
		active := phase == "active" && !loadFailed
		if unit["role"] == editor.RoleReadiness {
			// The result of the gate is the health answer, not the state.
			loadFailed = false
		}
		unavailable = unavailable || loadFailed || (mode == "on-demand" && load == "masked" && phase == "inactive")
		running = running || active && unit["role"] == editor.RoleOwner
		unit["active"], unit["loadState"], unit["activeState"], unit["subState"] = active, load, phase, sub
		unit["memoryBytes"] = nil
		if memory, err := strconv.ParseUint(state["MemoryCurrent"], 10, 64); err == nil && memory != math.MaxUint64 {
			unit["memoryBytes"] = memory
		}
		if unit["role"] != editor.RoleReadiness && unit["role"] != editor.RoleActivation {
			phases = append(phases, phase)
		}
	}
	row["running"], row["resident"] = running, mode == "always"
	row["stateLabel"], row["statusLevel"] = controlStateLabel(phases, unavailable, running, mode, kind)
	if row["skipped"] != nil {
		row["stateLabel"], row["statusLevel"] = "Left out", "warning"
	}
	row["checkedAt"] = at
	return nil
}

func statusUnitNames(rows []editor.Object) ([]string, error) {
	var units []string
	seen := map[string]bool{}
	for _, row := range rows {
		rowUnits, ok := row["units"].([]editor.Object)
		if !ok {
			return nil, fmt.Errorf("status for %v has invalid units", row["id"])
		}
		for _, unit := range rowUnits {
			name, ok := unit["unit"].(string)
			if !ok || name == "" {
				return nil, fmt.Errorf("status for %v has an invalid unit name", row["id"])
			}
			if !seen[name] {
				units = append(units, name)
				seen[name] = true
			}
		}
	}
	return units, nil
}

func (control Control) Status(ctx context.Context) (map[string]any, error) {
	result, err := editor.Status(control.Options.Spec, control.Options.Schema, control.Effective)
	if err != nil {
		return nil, err
	}
	rows, ok := result["services"].([]editor.Object)
	if !ok {
		return nil, errors.New("application status has invalid services")
	}
	var applied unitplan.State
	if _, err := statefile.Decode(control.Reconciled, false, &applied); err != nil {
		return nil, err
	}
	for _, row := range rows {
		id := editor.String(row["id"], "")
		if reason := applied.Skipped[id]; reason != "" {
			row["skipped"] = reason
		}
		rowUnits, _ := row["units"].([]editor.Object)
		if len(rowUnits) == 0 {
			continue
		}
		// The target of a Compose application stays active without its containers.
		for _, unit := range applied.Members[editor.String(rowUnits[0]["unit"], "")] {
			rowUnits = append(rowUnits, editor.Object{"unit": unit, "role": editor.RoleContainer})
		}
		row["units"] = rowUnits
	}
	units, err := statusUnitNames(rows)
	if err != nil {
		return nil, err
	}
	var states map[string]map[string]string
	if len(units) != 0 {
		args := []string{"show", "--property=" + statusProperties, "--"}
		output, err := control.systemd(ctx, 30*time.Second, append(args, units...)...)
		if err != nil {
			return nil, err
		}
		states, err = parseUnitSnapshot(output)
		if err != nil {
			return nil, err
		}
	}
	revisions, ok := result["revisions"].(map[string]any)
	if !ok || revisions == nil {
		return nil, errors.New("application status has invalid revisions")
	}
	appliedLink := filepath.Join(filepath.Dir(control.Effective), generation.AppliedLink)
	_, appliedRevision := editor.ReadEffective(filepath.Join(appliedLink, filepath.Base(control.Effective)))
	revisions["applied"] = history.NullRevision(appliedRevision)
	checkTime := time.Now().UTC().Format(time.RFC3339Nano)
	for _, row := range rows {
		if err := enrichServiceStatus(row, states, checkTime); err != nil {
			return nil, err
		}
		observeMilestones(row, states, applied.StartUnits, appliedRevision == revisions["desired"])
		control.observeCredentials(row)
	}
	result["updatesCheckedAt"] = control.observeUpdates(rows)
	result["controller"] = "managed-services-v2"
	result["authentikProjection"] = authentik.ConvergenceStatus(
		cmp.Or(os.Getenv("NAS_V2_BLUEPRINT_STATUS"), authentik.ConvergencePath), appliedLink)
	return result, nil
}

// reconcile applies the saved desired state. Starting a unit that already runs
// only waits for that run, which may have read the state before this change.
func (control Control) reconcile(ctx context.Context) error {
	state, err := control.systemd(ctx, 30*time.Second, "show", "--property=ActiveState", "--value", "--", control.unit)
	if err != nil || strings.TrimSpace(string(state)) == "activating" {
		// The outcome of the earlier run does not matter here.
		_, _ = control.systemd(ctx, control.reconcileTimeout(), "start", "--", control.unit)
	}
	_, err = control.systemd(ctx, control.reconcileTimeout(), "start", "--", control.unit)
	return err
}

// failure returns what the last run of the reconcile unit reported.
func (control Control) failure(ctx context.Context) string {
	invocation, err := control.systemd(ctx, 30*time.Second, "show", "--property=InvocationID", "--value", "--", control.unit)
	id := strings.TrimSpace(string(invocation))
	if err != nil || !inputrule.Exact(id, inputrule.LowerHex, 32) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, control.journalctl, "--output=cat", "--no-pager", "--lines=200", "_SYSTEMD_INVOCATION_ID="+id) // #nosec G204 G702 -- installed launcher pins journalctl; the ID is checked above
	output, _, err := nativetool.Capture(cmd, 1<<20)
	if err != nil {
		return ""
	}
	var reasons []string
	for _, line := range strings.Split(string(output), "\n") {
		// Every V2 step names itself in front of its error.
		if reason, found := strings.CutPrefix(line, "V2 reconcile failed: "); found {
			reasons = append(reasons, reason)
		} else if strings.HasPrefix(line, "nas-v2") || strings.HasPrefix(line, "Error: ") {
			reasons = append(reasons, line)
		}
	}
	return fmt.Sprintf("%.4000s", strings.Join(reasons, "; "))
}

func (control Control) complete(ctx context.Context, result map[string]any, observe bool) (map[string]any, error) {
	// Before the apply, because a failed one brings the previous state back.
	credentials := control.missingCredentials()
	if err := control.reconcile(ctx); err != nil {
		if reason := control.failure(ctx); reason != "" {
			err = errors.New(reason)
		}
		if len(credentials) != 0 {
			err = fmt.Errorf("%w; %s", err, strings.Join(credentials, "; "))
		}
		return nil, editor.UncertainError{Err: fmt.Errorf("applying the desired state failed, so the appliance returns to the last one that worked: %w", err)}
	}
	if observe {
		status, err := control.Status(ctx)
		result["status"] = status
		if err != nil {
			result["statusWarning"] = fmt.Sprintf("mutation completed but live status could not be read: %v", err)
		}
	}
	return result, nil
}

func controlInput(source string, stdin io.Reader) (io.Reader, *os.File, error) {
	if source == "-" {
		return stdin, nil, nil
	}
	file, err := os.Open(source) // #nosec G304 G703 -- operator explicitly supplies the YAML or JSON file
	if err != nil {
		return nil, nil, err
	}
	return file, file, nil
}

// acquire keeps other operations away. An update waits for a running backup.
func acquire(classes []string, target string, automatic bool) (*oplock.Operation, error) {
	return oplock.Acquire("managed-services", classes, oplock.Options{WaitForBackup: 2 * time.Hour,
		Target: target, Record: automatic,
		Notice: func(message string) { fmt.Fprintln(os.Stderr, message) }})
}

func (control Control) Command(ctx context.Context, args []string, stdin io.Reader) (result map[string]any, err error) {
	action := args[0]
	if classes := Commands[action].classes; classes != nil {
		// Updates, setup and state restores own the same lock.
		operation, err := acquire(classes, strings.Join(args, " "), false)
		if err != nil {
			return nil, err
		}
		defer func() {
			operation.Ended(err)
			operation.Release()
		}()
	}
	switch action {
	case "status":
		return control.Status(ctx)
	case "review-data":
		return control.reviewData(ctx, args[1:])
	case "restore-data":
		return control.restoreData(ctx, args[1], args[2], len(args) == 4)
	case "check-updates":
		return control.checkUpdates(ctx, len(args) == 2)
	case "update-application":
		return control.updateApplication(ctx, args[1], len(args) == 3)
	case "document":
		return editor.Inspect(control.Options.Spec, control.Options.Schema)
	case "reconcile", "apply":
		return control.complete(ctx, map[string]any{"ok": true}, true)
	case "split", "remove-application":
		var result map[string]any
		var err error
		if action == "split" {
			result, err = editor.Split(control.Options, args[1])
		} else {
			result, err = editor.RemoveApplication(control.Options, args[1], args[2])
		}
		if err != nil {
			return nil, err
		}
		return control.complete(ctx, result, false)
	case "set":
		result, err := editor.EditModes(map[string]string{args[1]: args[2]}, control.Options)
		if err != nil {
			return nil, err
		}
		modes, ok := result["effectiveModes"].(map[string]string)
		if !ok || modes[args[1]] == "" {
			return nil, errors.New("the change did not report an effective mode")
		}
		mode := modes[args[1]]
		return control.complete(ctx, map[string]any{"ok": true, "authority": control.Options.Spec,
			"service": args[1], "requestedMode": args[2], "effectiveMode": mode}, true)
	}
	input, inputFile, err := controlInput(args[1], stdin)
	if err != nil {
		return nil, err
	}
	if inputFile != nil {
		defer inputFile.Close()
	}
	request := editor.Input{Revision: args[2], JSON: strings.HasSuffix(action, "-json-document")}
	if len(args) == 4 {
		request.Application = args[3]
	}
	if strings.HasPrefix(action, "review-") {
		change, err := editor.Replacement(input, control.Options, request)
		if err != nil {
			return nil, err
		}
		return editor.Review(control.Options, request.Revision, change)
	}
	result, err = editor.Replace(input, control.Options, request)
	if err != nil {
		return nil, err
	}
	return control.complete(ctx, result, false)
}

var (
	runtime = []string{"runtime"}
	// A backup must not read data that an update removes.
	update = []string{"runtime", "update"}
)

// Commands maps each command to its argument counts, the position of
// its revision, or 0, and the operation classes of a change.
var Commands = map[string]struct {
	Min, Max, Revision int
	classes            []string
}{
	"status": {1, 1, 0, nil}, "document": {1, 1, 0, nil},
	"reconcile": {1, 1, 0, runtime}, "apply": {1, 1, 0, runtime}, "set": {3, 3, 0, runtime},
	"replace-document": {3, 4, 2, runtime}, "replace-json-document": {3, 4, 2, runtime},
	"review-document": {3, 4, 2, nil}, "review-json-document": {3, 4, 2, nil},
	"remove-application": {3, 3, 1, runtime}, "split": {2, 2, 1, runtime},
	"review-data": {1, 3, 0, nil}, "restore-data": {3, 4, 0, runtime},
	"check-updates": {1, 2, 0, nil}, "update-application": {2, 3, 0, update},
}
