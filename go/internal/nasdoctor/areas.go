package nasdoctor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/healthrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/unitstate"
)

const protectedTarget = "nas-protected-services.target"

// Observation qualifies what a check saw. It is empty for a current one.
type Observation string

const (
	// StaleObservation is an answer that is too old to rely on.
	StaleObservation Observation = "stale"
	// MissingObservation means that nothing has answered yet.
	MissingObservation Observation = "missing"
)

func (c Check) in(area string) Check           { c.Area = area; return c }
func (c Check) observed(how Observation) Check { c.Observation = how; return c }

func (c Check) answer() healthrule.State {
	switch {
	case c.Observation == StaleObservation:
		return healthrule.Stale
	case c.Observation == MissingObservation || c.Status == Indeterminate:
		return healthrule.Unknown
	case c.Status == OK || c.Status == Info:
		return healthrule.OK
	case c.Status == Warning:
		return healthrule.Attention
	}
	return healthrule.Failed
}

var stateNames = map[healthrule.State]string{
	healthrule.Unknown: "unknown", healthrule.OK: "ok", healthrule.Stale: "stale",
	healthrule.Attention: "attention", healthrule.Failed: "failed",
}

// Area is the answer for one subject of the appliance. The state is one of ok,
// attention, failed, stale and unknown.
type Area struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	State   string `json:"state"`
	Summary string `json:"summary"`
}

var areaLabels = []struct{ id, label string }{
	{"access", "Access"}, {"secrets", "Secrets"}, {"storage", "Storage"}, {"services", "Services"},
	{"configuration", "Configuration"}, {"identity", "Identity"}, {"backup", "Backup"}, {"recovery", "Recovery"},
}

// summarizeAreas folds the checks into one answer per area and names the check
// that decided it.
func summarizeAreas(checks []Check) []Area {
	areas := make([]Area, 0, len(areaLabels))
	for _, item := range areaLabels {
		var answers []healthrule.State
		for _, check := range checks {
			if check.Area == item.id {
				answers = append(answers, check.answer())
			}
		}
		state := healthrule.Area(answers)
		area := Area{ID: item.id, Label: item.label, State: stateNames[state], Summary: "Nothing was checked"}
		if state == healthrule.OK {
			area.Summary = "Every check passed"
		}
		// A good area still says what is worth knowing, such as a locked NAS.
		decisive := slices.IndexFunc(checks, func(check Check) bool {
			return check.Area == item.id && check.answer() == state && check.Status != OK
		})
		if decisive >= 0 {
			area.Summary = checks[decisive].Summary
		}
		areas = append(areas, area)
	}
	return areas
}

// lifecycle is how far the appliance is meant to be started.
type lifecycle int

const (
	beforeSetup lifecycle = iota
	locked
	unlocked
)

func (d *Doctor) lifecycle() lifecycle {
	if _, err := os.Stat(d.cfg.Ready); err == nil {
		return unlocked
	}
	if d.setupAge() > 0 {
		return locked
	}
	return beforeSetup
}

// signInUnits run in every lifecycle: they carry the setup, the unlock page and
// the way back in.
var signInUnits = []string{
	"caddy.service", "nas-authentik-proxy-outpost.service", "nas-cockpit-sso.service", "nas-cockpit-gate.service",
	"postgresql.service", "authentik-migrate.service", "authentik-worker.service", "authentik.service",
}

const identitySync = "nas-identity-sync.service"

func unitArea(unit string) string {
	switch unit {
	case "caddy.service", "nas-authentik-proxy-outpost.service", "nas-cockpit-sso.service", "nas-cockpit-gate.service":
		return "access"
	case "postgresql.service", "nas-identity-sync.timer", "nas-vaultwarden-identity.service":
		return "identity"
	}
	for _, prefix := range []struct{ prefix, area string }{
		{"authentik", "identity"}, {"nas-zfs-", "storage"}, {"nas-managed-services-", "configuration"},
		{"restic-", "backup"}, {"nas-backup-", "backup"}, {"nas-syncoid", "backup"},
	} {
		if strings.HasPrefix(unit, prefix.prefix) {
			return prefix.area
		}
	}
	return "services"
}

// observedUnits is one look at the protected target and its members. The unit
// graph itself says which members are essential: the target requires them.
type observedUnits struct {
	states             map[string]unitstate.State
	essential, members []string
	err                error
}

func (d *Doctor) observeUnits() observedUnits {
	show := func(units ...string) (map[string]unitstate.State, error) {
		argv := []string{"systemctl", "show", "--property=" + unitstate.Properties + ",RemainAfterExit,Requires,Wants", "--"}
		out, err := d.output(append(argv, units...)...)
		if err != nil {
			return nil, err
		}
		return nascommon.ParseSystemdShow(out), nil
	}
	target, err := show(protectedTarget)
	if err != nil {
		return observedUnits{err: err}
	}
	if target[protectedTarget] == nil {
		return observedUnits{err: errors.New("systemd did not report " + protectedTarget)}
	}
	seen := observedUnits{essential: slices.Clone(signInUnits), members: slices.Clone(signInUnits)}
	if d.lifecycle() == unlocked {
		required := strings.Fields(target[protectedTarget]["Requires"])
		seen.essential = append(seen.essential, required...)
		seen.members = append(append(seen.members, required...), strings.Fields(target[protectedTarget]["Wants"])...)
	}
	slices.Sort(seen.members)
	seen.members = slices.DeleteFunc(slices.Compact(seen.members), func(unit string) bool { return strings.HasSuffix(unit, ".target") })
	seen.states, seen.err = show(append(slices.Clone(seen.members), identitySync)...)
	if seen.err == nil {
		seen.states[protectedTarget] = target[protectedTarget]
	}
	return seen
}

// unitChecks reports the members of each area. systemd counts a start that a
// condition skipped as a success, so the state of the target proves nothing
// about its members.
func (d *Doctor) unitChecks(seen observedUnits) []Check {
	if seen.err != nil {
		return []Check{check("services.units", Indeterminate, "The units of the NAS cannot be inspected").in("services").detail(seen.err.Error())}
	}
	var checks []Check
	for _, area := range areaLabels {
		status, count := OK, 0
		var problems, unseen []string
		for _, unit := range seen.members {
			if unitArea(unit) != area.id {
				continue
			}
			count++
			state, essential := seen.states[unit], slices.Contains(seen.essential, unit)
			// An optional member that ended cleanly was stopped or is idle.
			finite := !essential || state["Type"] == "oneshot" && state["RemainAfterExit"] != "yes"
			problem, verdict := unitstate.Observe(unit, state, true, finite)
			switch {
			case verdict == healthrule.Fine:
			case verdict == healthrule.NotObserved:
				unseen = append(unseen, unit)
			case essential && verdict != healthrule.IsStarting && verdict != healthrule.IsStopping:
				status, problems = Critical, append(problems, problem)
			default:
				status, problems = worse(status, Warning), append(problems, problem)
			}
		}
		if count == 0 {
			continue
		}
		id := area.id + ".units"
		switch {
		case status == Critical:
			checks = append(checks, check(id, status, "An essential unit does not run").in(area.id).detail(strings.Join(problems, "; ")).
				remediation("Read journalctl -u UNIT, repair the cause, then run sudo nas-secrets activate"))
		case status == Warning:
			checks = append(checks, check(id, status, "A unit is not in its intended state").in(area.id).detail(strings.Join(problems, "; ")).
				remediation("Read journalctl -u UNIT, then restart the unit"))
		case len(unseen) != 0:
			checks = append(checks, check(id, Indeterminate, "The state of a unit is unknown").in(area.id).detail(strings.Join(unseen, ", ")))
		default:
			checks = append(checks, check(id, OK, fmt.Sprintf("%d unit(s) are in their intended state", count)).in(area.id))
		}
	}
	return checks
}

// secretsChecks compares the two witnesses of the unlock: the marker that
// activation leaves and the target that it starts.
func (d *Doctor) secretsChecks(seen observedUnits) []Check {
	const id = "secrets.runtime"
	_, err := os.Stat(d.cfg.Ready)
	ready := err == nil
	result := check(id, OK, "The machine secrets are active")
	activity := seen.states[protectedTarget]["ActiveState"]
	switch {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		result = check(id, Indeterminate, "The state of the machine secrets is unknown").detail(err.Error())
	case seen.err != nil:
		result = check(id, Indeterminate, "The protected services cannot be inspected").detail(seen.err.Error())
	case ready && activity == "activating":
		result = check(id, Warning, "The protected services are starting")
	case ready && activity != "active":
		result = check(id, Critical, "The NAS is unlocked, but its protected services were not started completely").
			detail(protectedTarget + " is " + activity).remediation("Run sudo nas-secrets activate")
	case !ready && activity == "active":
		result = check(id, Critical, "The protected services run although the machine secrets are locked").
			remediation("Run sudo nas-secrets activate, or sudo nas-secrets stop")
	case !ready && d.lifecycle() == beforeSetup:
		result = check(id, Info, "The setup creates the machine secrets").observed(MissingObservation)
	case !ready:
		result = check(id, Info, "The NAS is locked").remediation("Unlock the NAS at /unlock/")
	}
	checks := []Check{result}
	if raw, err := os.ReadFile(d.cfg.TokenWarning); err == nil && strings.TrimSpace(string(raw)) != "" {
		checks = append(checks, check("secrets.authentik-token", Warning, "The Authentik API token must be replaced").detail(strings.TrimSpace(string(raw))))
	}
	return checks
}

func (d *Doctor) identitySyncCheck(seen observedUnits) Check {
	const id = "identity.sync"
	state := seen.states[identitySync]
	problem, verdict := unitstate.Observe(identitySync, state, true, true)
	switch {
	case seen.err != nil:
		return check(id, Indeterminate, "The identity check cannot be inspected").detail(seen.err.Error())
	case d.lifecycle() != unlocked:
		return check(id, Info, "The identity policy is checked while the NAS is unlocked").observed(MissingObservation)
	case verdict == healthrule.Fine:
		return check(id, OK, "The last check of the identity policy succeeded")
	case verdict == healthrule.NotObserved || verdict == healthrule.IsStopped || verdict == healthrule.IsStarting:
		return check(id, Info, "The identity policy was not checked yet").observed(MissingObservation)
	}
	return check(id, Warning, "The last check of the identity policy did not succeed").detail(problem).
		remediation("Read journalctl -u " + identitySync)
}

// applicationStatus is the part of the status of Managed Services V2 that the
// doctor reports. nas-v2 derives it; the doctor does not repeat its rules.
type applicationStatus struct {
	Error    string `json:"error"`
	Services []struct {
		ID         string   `json:"id"`
		Label      string   `json:"label"`
		Problems   []string `json:"problems"`
		Milestones struct {
			Converged string `json:"converged"`
		} `json:"milestones"`
	} `json:"services"`
	Authentik struct {
		Outcome     string `json:"outcome"`
		Observation struct {
			LastError string `json:"lastError"`
		} `json:"observation"`
	} `json:"authentikProjection"`
}

// applicationChecks reports the applications and their access rules.
func (d *Doctor) applicationChecks() (applications, access Check) {
	applications = check("services.applications", OK, "").in("services")
	access = check("identity.applications", OK, "Authentik has the access rules of the applications").in("identity")
	if d.lifecycle() != unlocked {
		applications.Status, applications.Summary = Info, "Applications run while the NAS is unlocked"
		access.Status, access.Summary = Info, "The access rules of the applications are written while the NAS is unlocked"
		return applications.observed(MissingObservation), access.observed(MissingObservation)
	}
	var status applicationStatus
	result, err := d.run([]string{d.cfg.CompilerPath, "control", "status"}, "", time.Minute)
	if err == nil && result.ReturnCode != 0 {
		err = errors.New(strings.TrimSpace(result.Stderr))
	}
	if err == nil {
		err = json.Unmarshal([]byte(result.Stdout), &status)
	}
	if err != nil {
		applications.Status, applications.Summary = Indeterminate, "The state of the applications is unknown"
		access.Status, access.Summary = Indeterminate, "The state of the access rules is unknown"
		return applications.detail(err.Error()), access.detail(err.Error())
	}

	var problems, unseen []string
	if status.Error != "" {
		problems = append(problems, status.Error)
	}
	for _, service := range status.Services {
		name := service.Label
		if name == "" {
			name = service.ID
		}
		if len(service.Problems) != 0 {
			problems = append(problems, name+": "+strings.Join(service.Problems, ", "))
		} else if service.Milestones.Converged != "yes" {
			unseen = append(unseen, name)
		}
	}
	switch {
	case len(problems) != 0:
		applications.Status, applications.Summary = Warning, "An application needs attention"
		applications = applications.detail(strings.Join(problems, "; ")).remediation("See Managed services in Cockpit, or run nas-managed-services-control status")
	case len(unseen) != 0:
		applications.Status, applications.Summary = Indeterminate, "The state of an application is unknown"
		applications = applications.detail(strings.Join(unseen, ", "))
	default:
		applications.Summary = fmt.Sprintf("%d application(s) reached their desired state", len(status.Services))
	}

	switch outcome := status.Authentik.Outcome; outcome {
	case "converged":
	case "applying", "retrying":
		access.Status, access.Summary = Info, "The access rules of the applications are being written"
		access = access.observed(MissingObservation)
	case "generation-not-observed", "superseded":
		access.Status, access.Summary = Warning, "Authentik has the access rules of an earlier state"
		access = access.observed(StaleObservation).remediation("Read journalctl -u nas-managed-services-authentik-reconcile")
	case "exhausted", "failed":
		access.Status, access.Summary = Warning, "The access rules of the applications could not be written"
		access = access.detail(status.Authentik.Observation.LastError).remediation("Read journalctl -u nas-managed-services-authentik-reconcile")
	default:
		access.Status, access.Summary = Indeterminate, "The state of the access rules is unknown"
	}
	return applications, access
}

// recoveryCheck says whether a backup was ever restored. A run that succeeded
// does not prove that.
func recoveryCheck(verified backuprule.Evidence) Check {
	const id = "recovery.restore"
	switch verified {
	case backuprule.Yes:
		return check(id, OK, "The latest backup was restored and checked on this host")
	case backuprule.No:
		return check(id, Warning, "The latest check of a restored backup did not succeed").
			remediation("Start nas-backup-restore-verify.service and read its journal")
	case backuprule.Unknown:
	}
	return check(id, Info, "No backup was restored and checked yet").observed(MissingObservation)
}
