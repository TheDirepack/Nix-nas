package nasdoctor

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/healthrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const protectedTarget = "nas-protected-services.target"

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
	case "postgresql.service", "nas-identity-sync.timer":
		return "identity"
	}
	for _, prefix := range []struct{ prefix, area string }{
		{"authentik", "identity"}, {"nas-storage-replication", "backup"}, {"nas-storage-", "storage"}, {"nas-managed-services-", "configuration"},
		{"hangar-", "backup"}, {"nas-backup-", "backup"},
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
	states             map[string]healthrule.UnitState
	essential, members []string
	err                error
}

func (d *Doctor) observeUnits() observedUnits {
	show := func(units ...string) (map[string]healthrule.UnitState, error) {
		argv := []string{"systemctl", "show", "--property=" + healthrule.Properties + ",RemainAfterExit,Requires,Wants", "--"}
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
			problem, verdict := healthrule.Observe(unit, state, true, finite)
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
	if d.lifecycle() != beforeSetup {
		checks = append(checks, d.databaseCopyCheck())
	}
	return checks
}

// databaseCopyCheck: the password database is on the system disk and holds the
// only key of the pool.
func (d *Doctor) databaseCopyCheck() Check {
	const id, download = "secrets.database-copy", "Download a copy on the Operations page of Cockpit and keep it outside the NAS"
	last, current, err := backupstatus.LastDatabaseCopy(d.cfg.Database, d.cfg.DatabaseCopy)
	switch {
	case errors.Is(err, fs.ErrNotExist) && last.SHA256 == "":
		return check(id, Warning, "No copy of the password database outside the NAS is known").remediation(download)
	case err != nil:
		return check(id, Indeterminate, "The last copy of the password database is unknown").detail(err.Error())
	case !current:
		return check(id, Warning, "The password database changed since its last copy on "+last.CopiedAt.Format(time.DateOnly)).remediation(download)
	}
	return check(id, OK, "The password database is the same as its copy of "+last.CopiedAt.Format(time.DateOnly))
}

func (d *Doctor) identitySyncCheck(seen observedUnits) Check {
	const id = "identity.sync"
	state := seen.states[identitySync]
	problem, verdict := healthrule.Observe(identitySync, state, true, true)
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

func (d *Doctor) unitCheck() Check {
	const id = "runtime.failed-units"
	out, err := d.output("systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "--full")
	if err != nil {
		return check(id, Indeterminate, "systemd units cannot be inspected").detail(err.Error())
	}
	var failed []string
	for line := range strings.Lines(out) {
		if fields := strings.Fields(line); len(fields) > 0 {
			failed = append(failed, fields[0])
		}
	}
	if len(failed) != 0 {
		return check(id, Warning, fmt.Sprintf("%d systemd unit(s) failed", len(failed))).detail(strings.Join(failed, ", ")).
			remediation("Read journalctl -u UNIT, then restart the unit")
	}
	return check(id, OK, "No systemd unit is in the failed state")
}
