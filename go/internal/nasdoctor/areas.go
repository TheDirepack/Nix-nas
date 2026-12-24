package nasdoctor

import (
	"os"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/healthrule"
)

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
